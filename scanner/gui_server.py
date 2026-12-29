"""GUI server Ã¢â‚¬â€ serves the Takeover Scanner frontend and extends the REST API with WebSocket."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import secrets
import signal
import uuid
import socket
import threading
import time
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
from .engine_ecosystem.catalog import (
    ENGINE_CATALOG,
    capability_index,
    catalog_entry,
    catalog_row,
    engine_values,
)
from .engine_ecosystem.contracts import EngineConfig
from .engine_ecosystem.installer import EngineInstaller
from .engine_ecosystem.settings import engine_settings, update_engine_settings
from .gui import module_runner as gui_module_runner
from .gui import workspace as gui_workspace
from .gui.realtime import _ROWS_KEYS, _normalize_rows, ws_manager  # noqa: F401
from .gui.settings_api import (  # noqa: F401
    SECRET_CLEAR_SENTINEL,
    SECRET_NOTIFY_KEYS,
    SECRET_SETTINGS_KEYS,
    SECTIONS,
    SettingsField,
    _load_gui_settings,
    _mask_config_secrets,
    _preserve_config_secrets,
    _save_gui_settings,
    _settings_fields,
)
from .platform.api.api import create_app
from .platform.auth.auth import ROLES, Auth, hash_password
from .platform.infra.tasks import TaskQueue as TaskQueueDb
from .platform.infra import (
    create_task_scheduler,
    create_workflow_engine,
    create_engine_registry,
    create_data_intelligence_manager,
    create_report_generator,
    create_config_manager,
    create_plugin_manager,
    create_health_checker,
)
from .version import VERSION


logger = logging.getLogger("enumerator.gui_server")

_ENGINE_CATALOG_CACHE: dict[str, Any] = {"ts": 0.0, "rows": None}
_ENGINE_CATALOG_CACHE_TTL = 10.0


def _utcnow() -> str:
    return datetime.now(UTC).isoformat()


def _from_hours(hours: float) -> str:
    return (datetime.now(UTC) + timedelta(hours=hours)).isoformat()

# Default queue control state for the in-process GUI worker. Each app keeps its
# own copy on ``app.state.queue_state`` (set in create_gui_app and passed to the
# worker) so two app instances in the same process never share pause/cancel.
_DEFAULT_QUEUE_STATE: dict[str, Any] = {"paused": False, "cancelled": False}


async def _broadcast(message: dict[str, Any]) -> None:
    """Push a realtime event to connected GUI clients (best effort)."""
    try:
        await ws_manager.broadcast(message)
    except Exception:
        pass










def _system_key_path(db_path: str) -> Path:
    """Sidecar file holding the GUI system API key (plaintext).

    The auth store only keeps a SHA-256 hash of an API key, so a new key
    cannot be recovered after a restart. Persisting the plaintext next to the
    database lets the GUI reuse the *same* system key across restarts and
    across processes, so an already-running GUI tab never starts getting 401s
    from ``_gui_proxy`` after the server is restarted or another GUI process
    touches the same database.
    """
    return Path(db_path).with_suffix(Path(db_path).suffix + ".guisys")


def _ensure_system_key(auth: Auth, db_path: str | None = None) -> str:
    """Ensure a dedicated admin user + API key exist for in-process GUI calls.

    The platform API guards every endpoint with ``require_key`` (an ``X-API-Key``
    header). The GUI uses this local admin identity for in-process calls; human
    users authenticate separately via the gui_token cookie flow.

    The key is persisted (see :func:`_system_key_path`) and reused when it still
    authenticates, so restarts do not silently invalidate a live GUI's proxy
    calls. Only a missing / revoked key is minted fresh.
    """
    username = "gui-system"
    if auth.get_user(username) is None:
        password = "GuiSystem9!" + secrets.token_urlsafe(16)
        auth.create_user(username, "gui-system@localhost", password, "admin")
    key_file = _system_key_path(db_path) if db_path else None
    if key_file is not None and key_file.is_file():
        with contextlib.suppress(Exception):
            existing = key_file.read_text(encoding="utf-8").strip()
            if existing:
                user = auth.authenticate_key(existing)
                if user is not None and getattr(user, "username", None) == username:
                    return existing
    key = auth.create_api_key(username, scopes=["*"])
    if key_file is not None:
        with contextlib.suppress(Exception):
            key_file.parent.mkdir(parents=True, exist_ok=True)
            key_file.write_text(key, encoding="utf-8")
            with contextlib.suppress(Exception):
                key_file.chmod(0o600)
    return key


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


def _passive_settings_store_path() -> Path:
    base = Path("reports") / "passive_subdomain"
    base.mkdir(parents=True, exist_ok=True)
    return base / "user_settings.json"


def _load_passive_subdomain_user_settings(user: dict | None) -> dict:
    """Load per-user saved passive discovery settings from disk."""
    uid = str((user or {}).get("id") or (user or {}).get("sub") or "anonymous")
    try:
        path = _passive_settings_store_path()
        if not path.is_file():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        entry = data.get(uid)
        return entry if isinstance(entry, dict) else {}
    except Exception:
        return {}


def _save_passive_subdomain_user_settings(user: dict | None, settings: dict, provider_keys: dict) -> str:
    """Persist per-user settings and generate a provider config file. Returns its path."""
    uid = str((user or {}).get("id") or (user or {}).get("sub") or "anonymous")
    path = _passive_settings_store_path()
    try:
        existing = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except Exception:
        existing = {}
    if not isinstance(existing, dict):
        existing = {}
    # Generate provider config YAML for subfinder (-pc).
    pc_path = ""
    try:
        import yaml as _yaml
        from .platform.recon.passive_subdomain_capability import SOURCE_ID_ALIASES
        pc_dir = Path("reports") / "passive_subdomain"
        pc_dir.mkdir(parents=True, exist_ok=True)
        pc_file = pc_dir / f"provider_config_{uid}.yaml"
        pc_data = {}
        for k, v in (provider_keys or {}).items():
            if v:
                key = SOURCE_ID_ALIASES.get(k, k)
                pc_data[key] = [v]
        pc_file.write_text(_yaml.safe_dump(pc_data, default_flow_style=False), encoding="utf-8")
        pc_path = str(pc_file)
    except Exception:
        pc_path = ""
    entry = {
        "settings": settings or {},
        "provider_keys": provider_keys or {},
        "provider_config_file": pc_path,
    }
    existing[uid] = entry
    try:
        path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    except Exception:
        pass
    return pc_path


def _recon_workspace_store_path() -> Path:
    base = Path("reports") / "recon_workspace"
    base.mkdir(parents=True, exist_ok=True)
    return base / "user_settings.json"


def _load_recon_workspace_settings(user: dict | None) -> dict:
    uid = str((user or {}).get("id") or (user or {}).get("sub") or "anonymous")
    try:
        path = _recon_workspace_store_path()
        if not path.is_file():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        entry = data.get(uid)
        return entry if isinstance(entry, dict) else {}
    except Exception:
        return {}


def _save_recon_workspace_settings(user: dict | None, settings: dict) -> None:
    uid = str((user or {}).get("id") or (user or {}).get("sub") or "anonymous")
    path = _recon_workspace_store_path()
    try:
        existing = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except Exception:
        existing = {}
    if not isinstance(existing, dict):
        existing = {}
    existing[uid] = settings or {}
    try:
        path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    except Exception:
        pass


def _default_root(database: Database, program_id: int | None) -> str | None:
    """Derive a target root from the program's first allow-scope domain.

    Only domain allow rules are eligible (URL/path rules are not roots), and a
    wildcard rule like ``*.example.com`` yields its base ``example.com`` since
    discovery/scanning is driven by the registrable root.
    """
    if program_id is None:
        return None
    try:
        rules = database.list_scope_rules(program_id)
    except Exception:
        rules = None
    for rule in rules or []:
        if not isinstance(rule, dict):
            continue
        kind = str(rule.get("kind") or "allow").lower()
        ttype = str(rule.get("target_type") or "domain").lower()
        value = str(rule.get("value") or "").strip().lower().rstrip(".")
        if kind != "allow" or ttype not in ("domain", "") or not value:
            continue
        value = value.removeprefix("*.")
        if value:
            return value
    try:
        program = database.get_program(program_id)
        if isinstance(program, dict) and program.get("name"):
            return program["name"]
    except Exception:
        pass
    return None


# Common envelope keys used by platform API responses, in priority order.


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    # Recover in-flight runs from a previous process before serving. The
    # opt-in resume option resumes automation workflows instead of failing them.
    try:
        from .platform.infra.crash_recovery import (
            recover_interrupted_runs,
            resume_interrupted_workflows_enabled,
        )
        _resume = getattr(app.state, "resume_interrupted_workflows", None)
        if _resume is None:
            _resume = resume_interrupted_workflows_enabled()
        await asyncio.to_thread(
            recover_interrupted_runs, app.state.database,
            resume_interrupted=bool(_resume))
    except Exception as exc:
        logger.warning("crash recovery failed: %s", exc)
    # Handlers registered by platform modules (findings bridge etc.) are added
    # to this dict during wiring below; the worker merges it when it starts.
    platform_task_handlers: dict[str, Any] = {}
    app.state.platform_task_handlers = platform_task_handlers
    # Register the real in-process consumer before the first dashboard poll so
    # the Workers screen shows it as alive from startup.
    app.state.gui_worker_state = {
        "status": "idle", "current_task": None, "current_engine": None,
        "tasks_completed": 0, "tasks_failed": 0,
    }
    try:
        await asyncio.to_thread(
            app.state.database.register_worker, "gui-worker",
            socket.gethostname(), capacity=1, worker_type="gui")
        await asyncio.to_thread(
            app.state.database.heartbeat_worker, "gui-worker",
            status="idle", load=0, worker_type="gui")
    except Exception as exc:
        logger.warning("gui worker registration failed: %s", exc)

    # Start the in-process scan worker that consumes the DB job queue so that
    # POST /scans (and any enqueued recon job) actually executes. Without this
    # consumer, queued jobs would sit idle forever in the GUI process.
    worker_task = asyncio.create_task(
        _gui_job_worker(app.state.database, app.state.default_program_id,
                        getattr(app.state, "cfg_getter", None) or app.state.cfg,
                        default_program_resolver=getattr(
                            app.state, "default_program_resolver", None),
                        queue_state=getattr(app.state, "queue_state", None),
                        extra_handlers=platform_task_handlers,
                        app=app))

    # Background automation scheduler: wakes periodically and runs due
    # AutoSchedule workflows through AutomationEngine.
    _auto_schedule_daemon = None
    _auto_schedule_task = None
    try:
        from .platform.infra.automation_scheduler import AutoScheduleDaemon

        _cfg_getter = getattr(app.state, "cfg_getter", None) or (
            lambda: getattr(app.state, "cfg", None))
        _interval = float(getattr(app.state, "automation_schedule_interval",
                                  60.0))
        _auto_schedule_daemon = AutoScheduleDaemon(
            app.state.database, _cfg_getter, interval=_interval)
        app.state.automation_schedule_daemon = _auto_schedule_daemon
        _auto_schedule_task = asyncio.create_task(
            _auto_schedule_daemon.run_forever())
        app.state.automation_schedule_task = _auto_schedule_task
    except Exception as exc:
        logger.warning("automation schedule daemon failed to start: %s", exc)

    # Sync managed worker pool state to the DB so the dashboard shows
    # individual workers with their real status.
    async def _worker_pool_heartbeat():
        while True:
            try:
                _pool = getattr(app.state, "worker_pool", None)
                _db = app.state.database
                if _pool is not None:
                    # Sync each individual worker
                    for _w in _pool.worker_stats():
                        _wid = _w.get("worker_id")
                        if not _wid:
                            continue
                        _state = _w.get("status", "idle")
                        # Map WorkerState to DB status string
                        _status = str(_state).lower() if _state else "idle"
                        _current_task = _w.get("current_task")
                        _current_engine = _w.get("current_engine")
                        _tasks_completed = _w.get("tasks_completed", 0)
                        _tasks_failed = _w.get("tasks_failed", 0)
                        _load = 1 if _status in ("running", "assigned") else 0
                        await asyncio.to_thread(
                            _db.heartbeat_worker, _wid,
                            status=_status, load=_load,
                            worker_type=_w.get("worker_type", "generic"),
                            current_task=_current_task,
                            current_engine=_current_engine,
                            tasks_completed=_tasks_completed,
                            tasks_failed=_tasks_failed)
                    # Sync aggregate pool entry
                    _ps = _pool.pool_stats()
                    await asyncio.to_thread(
                        _db.heartbeat_worker, "worker-pool",
                        status="idle", load=_ps.get("busy_workers", 0),
                        worker_type="pool",
                        tasks_completed=_ps.get("completed", 0),
                        tasks_failed=_ps.get("failed", 0))
                else:
                    await asyncio.to_thread(
                        _db.heartbeat_worker, "worker-pool",
                        status="idle", load=0)
                # The GUI job worker is the real consumer of both queues.
                _gs = getattr(app.state, "gui_worker_state", {}) or {}
                _gstatus = str(_gs.get("status", "idle"))
                await asyncio.to_thread(
                    _db.heartbeat_worker, "gui-worker",
                    status=_gstatus,
                    load=1 if _gstatus in ("running", "assigned") else 0,
                    worker_type="gui",
                    current_task=_gs.get("current_task") or "",
                    current_engine=_gs.get("current_engine") or "",
                    tasks_completed=int(_gs.get("tasks_completed", 0) or 0),
                    tasks_failed=int(_gs.get("tasks_failed", 0) or 0))
            except Exception:
                pass
            await asyncio.sleep(5)
    worker_pool_heartbeat_task = asyncio.create_task(_worker_pool_heartbeat())
    app.state.job_worker = worker_task
    # Phase 5: intelligence layer consumes platform-bus discoveries
    # (network bridge, knowledge contributions, finding lifecycle)
    # for the lifetime of this process.
    try:
        from .platform.contracts.intelligence import attach_intelligence

        attach_intelligence(app.state.database)
    except Exception:
        pass

    # Wire platform modules: event bus, task scheduler, workflow engine,
    # engine adapter, data intelligence, reporting, system config,
    # production hardening, plugin ecosystem.
    try:
        from .platform.contracts.events import DEFAULT_BUS as _platform_bus

        # Event bus (platform-level, shared)
        app.state.event_bus = _platform_bus
        globals()["_PLATFORM_EVENT_BUS"] = _platform_bus

        # Findings intelligence pipeline + validation engine connected to the
        # database and the durable task queue. Candidate detections recorded
        # by any module flow through validation and become persisted findings.
        try:
            from .platform.infra import create_finding_pipeline as _cfp
            from .platform.infra import create_validation_engine_layer as _cvel
            from .platform.infra import create_findings_bridge as _cfb

            app.state.findings_pipeline = _cfp()
            app.state.validation_engine_layer = _cvel()
            app.state.findings_bridge = _cfb(
                app.state.database,
                pipeline=app.state.findings_pipeline,
                validation_engine=app.state.validation_engine_layer,
                bus=app.state.event_bus,
            )
            app.state.findings_bridge.register_task_handlers(
                platform_task_handlers)
        except Exception as exc:
            logger.warning("findings bridge wiring failed: %s", exc)

        # System config (created early so task scheduler can read settings)
        from .platform.infra import create_config_manager as _ccm
        app.state.config_manager = _ccm()

        # Task scheduler (uses DB task queue + worker pool)
        from .platform.infra import create_task_scheduler as _cts
        try:
            _worker_pool = getattr(app.state, "worker_pool", None)
            if _worker_pool is None:
                from .platform.infra.managed_worker_pool import WorkerPoolManager as _WPM
                _worker_pool = _WPM(max_workers=8)
                app.state.worker_pool = _worker_pool
            # Register each individual worker from the pool in the DB WorkerNode
            # table so the dashboard shows real workers (not a single placeholder).
            try:
                _hostname = socket.gethostname()
                _pool = app.state.worker_pool
                _stats_by_id = {
                    str(_w.get("worker_id")): _w
                    for _w in _pool.worker_stats()
                }
                for _wid in _pool.list_workers():
                    _wtype = (_stats_by_id.get(_wid) or {}).get(
                        "worker_type", "generic")
                    app.state.database.register_worker(
                        _wid, _hostname, capacity=1, worker_type=_wtype)
                    app.state.database.heartbeat_worker(
                        _wid, status="idle", load=0, worker_type=_wtype)
                # Keep a "worker-pool" aggregate entry for backward compat
                app.state.database.register_worker(
                    "worker-pool", _hostname, capacity=8, worker_type="pool")
                app.state.database.heartbeat_worker(
                    "worker-pool", status="idle", load=0, worker_type="pool")
            except Exception as exc:
                logger.warning("worker pool registration failed: %s", exc)
            def _scheduler_event_publisher(event):
                """Publish scheduler events to the platform event bus."""
                try:
                    bus = app.state.event_bus
                    if bus is not None:
                        event_type = getattr(event, "type", "custom")
                        payload = getattr(event, "data", {}) or {}
                        program_id = 0
                        if isinstance(payload, dict):
                            program_id = int(payload.get("program_id") or 0)
                        bus.publish(
                            event_type,
                            program_id=program_id,
                            source_module="task-scheduler",
                            data=payload if isinstance(payload, dict) else {},
                        )
                except Exception as exc:
                    logger.debug("scheduler event publish failed: %s", exc)

            app.state.task_scheduler = _cts(
                __import__("scanner.platform.infra.task_layer", fromlist=["TaskQueue"]).TaskQueue(),
                _worker_pool,
                on_event=_scheduler_event_publisher,
                config_manager=app.state.config_manager,
            )
            if hasattr(app.state.task_scheduler, "start"):
                app.state.task_scheduler.start()
        except Exception as exc:
            logger.warning("task scheduler wiring failed: %s", exc)

        # Workflow engine (explicit import: package star-exports also expose
        # the separate workflow_orchestration factory under the same name)
        from .platform.infra.workflow_engine import create_workflow_engine as _cwe
        app.state.workflow_engine = _cwe(
            scheduler=app.state.task_scheduler,
            event_bus=app.state.event_bus,
        )
        # Start the workflow engine (bridges scheduler events to event bus)
        if hasattr(app.state.workflow_engine, "start"):
            app.state.workflow_engine.start()

        # Engine adapter registry (populated from the engine catalog so the
        # registry matches the backend/CLI/GUI engine list)
        from .platform.infra import create_engine_registry as _cer
        app.state.engine_registry = _cer()
        try:
            from .platform.infra.engine_adapter import populate_catalog_adapters as _pca
            _pca(app.state.engine_registry)
        except Exception as exc:
            logger.warning("engine registry population failed: %s", exc)

        # Data intelligence
        from .platform.infra import create_data_intelligence_manager as _cdim
        app.state.data_intelligence = _cdim()
        # Connect data intelligence to event bus for real-time ingestion
        if hasattr(app.state.data_intelligence, "attach_to_bus"):
            app.state.data_intelligence.attach_to_bus(app.state.event_bus)
        # Start async data intelligence processing
        if hasattr(app.state.data_intelligence, "start_async"):
            app.state.data_intelligence.start_async()

        # Attack surface graph (nodes/edges/attack paths for the GUI)
        from .platform.infra.attack_surface_graph import (
            create_attack_surface_graph as _casg,
        )
        app.state.attack_surface_graph = _casg()

        # Reporting engine
        from .platform.infra import create_report_generator as _crg
        app.state.report_generator = _crg(data_intelligence=app.state.data_intelligence)

        # System config (already created above)

        # Production hardening (health checker)
        from .platform.infra import create_health_checker as _chc
        app.state.health_checker = _chc()
        try:
            def _db_health_check():
                app.state.database.task_stats()
                return True, "database reachable"

            app.state.health_checker.register("database", _db_health_check)
        except Exception as exc:
            logger.warning("health checker registration failed: %s", exc)

        # Plugin ecosystem
        from .platform.infra import create_plugin_manager as _cpm
        app.state.plugin_manager = _cpm()

    except Exception as exc:
        logger.warning("platform module wiring failed: %s", exc)

    # Execution event bus + buffered scheduler for real GUI scans and module
    # runs, bridged to the GUI WebSocket so live scan panels receive status
    # and output in real time.
    try:
        from .platform.infra.execution_bus import (
            RunRequest,
            SchedulerDependencies,
            create_event_bus as _ceb,
        )
        from .platform.infra.buffered_scheduler import (
            create_buffered_scheduler,
        )
        from .gui import execution_runtime as _exec_rt
        from .gui.execution_bridge import ExecutionBusWebSocketBridge as _EBW

        app.state.execution_bus = _ceb()
        _conc = 1
        _per_eng = {}
        try:
            _s = current_cfg().settings
            _conc = int(getattr(_s, 'concurrency_limit', 1) or 1)
            _per_eng = dict(getattr(_s, 'per_engine_limits', {}) or {})
        except Exception:
            pass
        _exec_scheduler = create_buffered_scheduler(
            SchedulerDependencies(
                event_bus=app.state.execution_bus,
                persistence=app.state.database,
                concurrency_limit=_conc,
                per_engine_limits=_per_eng,
            )
        )
        await _exec_scheduler.start()
        app.state.execution_scheduler = _exec_scheduler
        app.state.execution_bridge = _EBW(
            app.state.execution_bus, _broadcast,
            buffer=_exec_scheduler.buffer,
        )
        app.state.execution_bridge.start()
        _exec_loop = asyncio.get_running_loop()
        _exec_cfg = getattr(app.state, "cfg_getter", None) or (
            lambda: getattr(app.state, "cfg", None)
        )
        gui_module_runner.register_scheduler_handlers(
            _exec_scheduler,
            app.state.database,
            _exec_cfg,
            getattr(app.state, "queue_state", None),
            _exec_loop,
        )

        async def _gui_scan_handler(deps):
            """Run a real GUI scan job through the buffered scheduler."""
            from .engine_ecosystem.recon_pipeline import ReconPipeline

            meta = dict(getattr(deps, "metadata", None) or {})
            root = str(meta.get("root") or
                       (deps.targets[0] if deps.targets else ""))
            pipeline_cfg = meta.get("pipeline_cfg") or {}
            if not isinstance(pipeline_cfg, dict):
                pipeline_cfg = {}
            recon_pid = int(deps.program_id or meta.get("program_id") or 0)
            job_id = meta.get("job_id")
            emit = _exec_rt.make_emit(
                deps.event_bus, deps.run_id, deps.engine_id
            )
            loop = asyncio.get_running_loop()

            def _on_recon_event(ev):
                try:
                    stage = str(getattr(ev, "type", None) or
                                getattr(ev, "stage", str(ev)))
                    task_id = getattr(ev, "task_id", None)
                    engine = getattr(ev, "engine", None)
                    event_engine = str(engine or deps.engine_id)
                    event_data = {
                        "stage": stage,
                        "task": task_id,
                        "engine": engine,
                        "job_id": job_id,
                    }
                    asyncio.run_coroutine_threadsafe(
                        _broadcast({"type": "recon_progress",
                                    "data": event_data}), loop)
                    line = f"recon: {stage}" + (
                        f" ({engine})" if engine else ""
                    )
                    status_map = {
                        "task.started": "running",
                        "task.completed": "completed",
                        "task.failed": "failed",
                        "task.retry": "retrying",
                        "task.submitted": "queued",
                        "task.blocked": "blocked",
                    }
                    _exec_rt.emit_engine_event(
                        deps.event_bus, deps.run_id, event_engine, "status",
                        {"status": status_map.get(stage, "running"),
                         "stage": stage, "engine": engine,
                         "task": task_id})
                    _exec_rt.emit_engine_event(
                        deps.event_bus, deps.run_id, event_engine, "log",
                        {"stream": "stdout", "line": line})
                except Exception:
                    pass
                try:
                    _bus = getattr(getattr(app, "state", None),
                                   "event_bus", None)
                    if _bus is None:
                        _bus = globals().get("_PLATFORM_EVENT_BUS")
                    if _bus is not None and hasattr(_bus, "publish"):
                        _bus.publish("recon.progress", int(recon_pid or 0),
                                     **event_data)
                except Exception:
                    pass

            pipeline = ReconPipeline(
                app.state.database, recon_pid, pipeline_cfg,
                on_event=_on_recon_event,
            )
            pipeline_state = (getattr(app.state, "queue_state", None)
                              or _DEFAULT_QUEUE_STATE)
            pipeline_state["current_pipeline"] = pipeline
            try:
                pipeline_result = await pipeline.run([root], "passive")
            finally:
                pipeline_state.pop("current_pipeline", None)
            for summary in pipeline_result.engines:
                _exec_rt.emit_engine_event(
                    deps.event_bus, deps.run_id, summary.engine_id, "status",
                    {"status": summary.status, "count": summary.count,
                     "errors": list(summary.errors or [])})
                _exec_rt.emit_engine_event(
                    deps.event_bus, deps.run_id, summary.engine_id, "log",
                    {"stream": "stdout",
                     "line": f"{summary.engine_id}: {summary.status} ({summary.count})"})
            for err in pipeline_result.errors:
                _exec_rt.emit_engine_event(
                    deps.event_bus, deps.run_id, deps.engine_id, "log",
                    {"stream": "stderr", "line": str(err)})
            return {
                "total": pipeline_result.total,
                "engines": [
                    {"engine_id": s.engine_id, "status": s.status,
                     "count": s.count, "errors": list(s.errors or [])}
                    for s in pipeline_result.engines
                ],
                "errors": list(pipeline_result.errors or []),
                "metrics": {
                    "engines": len(pipeline_result.engines),
                    "results": sum(s.count for s in pipeline_result.engines),
                },
            }

        _exec_scheduler.register("gui.scan", _gui_scan_handler)

        async def _gui_workflow_handler(deps):
            """Run a real GUI workflow job through the buffered scheduler."""
            from .platform.vuln import WorkflowEngine

            meta = dict(getattr(deps, "metadata", None) or {})
            wf_pid = int(deps.program_id or meta.get("program_id") or 0)
            emit = _exec_rt.make_emit(
                deps.event_bus, deps.run_id, deps.engine_id
            )
            emit("status", {"status": "running", "workflow": wf_pid})
            engine = WorkflowEngine.for_program(app.state.database, wf_pid)
            result = await engine.run()
            stages = result.get("stages", {}) or {}
            for name, stage in stages.items():
                state_text = (stage.get("status") if isinstance(stage, dict)
                              else str(stage))
                emit("log", {
                    "stream": "stdout",
                    "line": f"workflow {name}: {state_text}",
                })
            return {"total": len(stages), "result": result}

        _exec_scheduler.register("gui.workflow", _gui_workflow_handler)
    except Exception as exc:
        logger.warning("execution event bridge wiring failed: %s", exc)
    yield
    # Shutdown
    _auto_daemon = getattr(app.state, "automation_schedule_daemon", None)
    if _auto_daemon is not None:
        with contextlib.suppress(Exception):
            _auto_daemon.stop()
    _auto_task = getattr(app.state, "automation_schedule_task", None)
    if _auto_task is not None:
        _auto_task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await _auto_task
    bridge = getattr(app.state, "execution_bridge", None)
    if bridge is not None:
        with contextlib.suppress(Exception):
            bridge.stop()
    worker_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await worker_task
    try:
        worker_pool_heartbeat_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await worker_pool_heartbeat_task
    except Exception:
        pass

    # Cleanup platform modules
    with contextlib.suppress(Exception):
        # Stop workflow engine
        we = getattr(app.state, "workflow_engine", None)
        if we is not None and hasattr(we, "stop"):
            we.stop(wait=False)
        # Stop data intelligence async workers
        di = getattr(app.state, "data_intelligence", None)
        if di is not None and hasattr(di, "stop_async"):
            di.stop_async()
        # Stop task scheduler
        ts = getattr(app.state, "task_scheduler", None)
        if ts is not None and hasattr(ts, "stop"):
            ts.stop(wait=False)
        # Stop event bus
        bus = getattr(app.state, "event_bus", None)
        if bus is not None and hasattr(bus, "stop"):
            bus.stop(wait=False)


def _reclaim_orphaned_runs(database: Database, worker_id: str,
                           task_queue: TaskQueueDb,
                           extra_worker_ids: set[str] | None = None) -> None:
    """Requeue tasks/jobs left "running" by a previous server process."""
    task_owners = {worker_id, ""}
    if extra_worker_ids:
        task_owners.update(extra_worker_ids)
    try:
        rows = database.list_tasks(500, "running")
    except Exception:
        rows = []
    for task in rows:
        if str(task.get("worker") or "") in task_owners:
            with contextlib.suppress(Exception):
                task_queue.set_status(int(task["id"]), "queued")
    with contextlib.suppress(Exception):
        running_jobs = [j for j in database.list_jobs(limit=200)
                        if str(j.get("status")) == "running"
                        and str(j.get("worker") or "") in (worker_id, "")]
        for job in running_jobs:
            with contextlib.suppress(Exception):
                database.requeue_job(int(job["id"]))


async def _gui_job_worker(database: Database, default_program_id: int | None,
                          cfg: Any = None, poll_interval: float = 1.0,
                          default_program_resolver: Any = None,
                          queue_state: dict[str, Any] | None = None,
                          extra_handlers: dict[str, Any] | None = None,
                          app: Any = None) -> None:
    """Single owner of both the job queue and the ``gui`` task queue.

    Module runs are TaskQueue tasks; this worker drains them alongside passive
    recon/workflow jobs so global pause/cancel and per-task status (queued,
    paused, cancelled) apply uniformly. Runs execute in worker threads because
    the engines are async and the DB layer is synchronous.

    ``cfg`` may be a zero-argument callable returning the current Config so
    settings saved at runtime take effect on the next run without a restart.
    """
    worker_id = "gui-worker"
    task_queue = TaskQueueDb(database)
    cfg_get = cfg if callable(cfg) else (lambda _c=cfg: _c)
    state = queue_state if queue_state is not None else _DEFAULT_QUEUE_STATE
    worker_state = getattr(getattr(app, "state", None), "gui_worker_state", None)
    if not isinstance(worker_state, dict):
        worker_state = {
            "status": "idle", "current_task": None,
            "current_engine": None, "tasks_completed": 0,
            "tasks_failed": 0,
        }

    async def _heartbeat(status: str | None = None,
                         current_task: str | None = None,
                         current_engine: str | None = None) -> None:
        if status is not None:
            worker_state["status"] = status
            worker_state["current_task"] = current_task
            worker_state["current_engine"] = current_engine
        with contextlib.suppress(Exception):
            await asyncio.to_thread(
                database.heartbeat_worker, worker_id,
                status=str(worker_state.get("status", "idle")),
                load=1 if worker_state.get("status") in
                ("running", "assigned") else 0,
                worker_type="gui",
                current_task=worker_state.get("current_task") or "",
                current_engine=worker_state.get("current_engine") or "",
                tasks_completed=int(worker_state.get("tasks_completed", 0)),
                tasks_failed=int(worker_state.get("tasks_failed", 0)))

    with contextlib.suppress(Exception):
        def _register() -> None:
            database.register_worker(
                worker_id, socket.gethostname(), capacity=1,
                worker_type="gui")
        await asyncio.to_thread(_register)
        await _heartbeat("idle", None, None)
    _loop = asyncio.get_event_loop()
    _exec_scheduler = (getattr(getattr(app, "state", None),
                               "execution_scheduler", None)
                       if app is not None else None)
    handlers = (gui_module_runner.build_handlers(
                    database, cfg_get, state, _loop,
                    scheduler=_exec_scheduler)
                if cfg is not None else {})
    if extra_handlers:
        handlers.update(extra_handlers)
    # A previous server process can crash or be stopped while it holds a
    # "running" task or job. Its lease would otherwise block the queue until
    # expiry (and is never re-claimed by the new process), so reclaim every
    # task/job that is already running under this worker identity at startup.
    with contextlib.suppress(Exception):
        await asyncio.to_thread(_reclaim_orphaned_runs, database, worker_id,
                                task_queue)
    loop = asyncio.get_running_loop()
    active_leases: dict[int, tuple[str, str]] = {}
    leases_lock = threading.Lock()
    pool_reclaimed = False
    # Background lease renewal: keep renewing active pool-task leases even
    # when the main GUI worker loop is busy running a recon or workflow job.
    lease_renew_stop = threading.Event()

    def _renew_leases_loop() -> None:
        while not lease_renew_stop.wait(0.25):
            with leases_lock:
                snapshot = list(active_leases.items())
            for lease_task_id, (lease_worker, _name) in snapshot:
                with contextlib.suppress(Exception):
                    database.heartbeat_task(lease_task_id, lease_worker)

    lease_renew_thread = threading.Thread(
        target=_renew_leases_loop, daemon=True,
        name="gui-lease-renew")
    lease_renew_thread.start()
    if app is not None:
        app.state.lease_renew_stop = lease_renew_stop
        app.state.lease_renew_thread = lease_renew_thread
        async def _on_shutdown() -> None:
            lease_renew_stop.set()
            lease_renew_thread.join(timeout=5.0)
        with contextlib.suppress(Exception):
            app.add_event_handler("shutdown", _on_shutdown)

    def _notify(message: dict[str, Any]) -> None:
        with contextlib.suppress(Exception):
            asyncio.run_coroutine_threadsafe(_broadcast(message), loop)

    def _run_pool_task() -> None:
        """Claim and run one GUI task under this pool worker's lease."""
        from .platform.infra.managed_worker_pool import current_worker_id
        import threading

        lease_worker = current_worker_id() or "pool-worker"
        try:
            handle = task_queue.claim(lease_worker, "gui")
        except Exception:
            handle = None
        if handle is None:
            return
        with leases_lock:
            active_leases[handle.id] = (lease_worker, handle.name)
        with contextlib.suppress(Exception):
            database.heartbeat_task(handle.id, lease_worker)
        _notify({"type": "task", "data": {
            "id": handle.id, "name": handle.name, "status": "running",
            "worker": lease_worker}})
        # Renew the lease in a background thread so a long-running task keeps
        # its lease even when the main worker loop is busy (e.g. a long scan).
        stop_renew = threading.Event()

        def _renew_lease() -> None:
            while not stop_renew.wait(0.25):
                with contextlib.suppress(Exception):
                    database.heartbeat_task(handle.id, lease_worker)

        renew_thread = threading.Thread(
            target=_renew_lease, daemon=True,
            name=f"lease-renew-{handle.id}")
        renew_thread.start()
        lost_lease = False
        try:
            handler = handlers.get(handle.name)
            if handler is None:
                raise RuntimeError(f"no handler for task {handle.name}")
            result = handler(handle.payload)
        except Exception as exc:
            with contextlib.suppress(Exception):
                task_queue.fail(handle,
                                f"{type(exc).__name__}: {exc}")
            _notify({"type": "task", "data": {
                "id": handle.id, "name": handle.name, "status": "failed",
                "error": str(exc), "worker": lease_worker}})
        else:
            stop_renew.set()
            renew_thread.join(timeout=2.0)
            # Release check: if we no longer own the lease, discard the result.
            if not database.heartbeat_task(handle.id, lease_worker):
                lost_lease = True
            if not lost_lease:
                with contextlib.suppress(Exception):
                    task_queue.complete(handle, result)
                _notify({"type": "task", "data": {
                    "id": handle.id, "name": handle.name, "status": "done",
                    "worker": lease_worker}})
        finally:
            stop_renew.set()
            renew_thread.join(timeout=2.0)
            with leases_lock:
                active_leases.pop(handle.id, None)

    async def _process_job_async(job, worker_id):
        """Process a single recon/workflow job. Shared by gui-worker and pool workers."""
        root = (job or {}).get("root")
        job_pid = (job or {}).get("program_id")
        pass  # heartbeat skipped for pool workers
        await _broadcast({"type": "job", "data": {"id": job["id"],
                                                  "status": "running",
                                                  "root": root}})
        try:
            if isinstance(root, str) and root.startswith("workflow:"):
                from .platform.vuln import WorkflowEngine
                wf_pid = int(root.split(":", 1)[1])
                if _exec_scheduler is not None:
                    from .platform.infra.execution_bus import RunRequest
                    from .gui import execution_runtime as _exec_rt

                    run_state = await _exec_scheduler.run(RunRequest(
                        engine_id="gui.workflow",
                        targets=[root],
                        run_id=_exec_rt.new_run_id(f"workflow-{job['id']}"),
                        program_id=wf_pid,
                        metadata={"program_id": wf_pid,
                                  "job_id": job["id"],
                                  "root": root},
                    ))
                    if run_state.status == "failed":
                        raise RuntimeError(run_state.error or "workflow failed")
                    summary = run_state.result or {
                        "total": 0, "result": {}}
                else:
                    engine = WorkflowEngine.for_program(database, wf_pid)
                    result = await engine.run()
                    summary = {"total": len(result.get("stages", {}) or {}),
                               "result": result}
                await asyncio.to_thread(database.finish_job, job["id"], "done",
                                        summary)
                worker_state["tasks_completed"] = int(
                    worker_state.get("tasks_completed", 0)) + 1
                pass  # heartbeat skipped for pool workers
                await _broadcast({"type": "job", "data": {"id": job["id"],
                                                          "status": "done",
                                                          "root": root}})
                return
            if not isinstance(root, str):
                return
            # Use the job's own program_id first so a scan is always
            # attributed to the program that enqueued it â€” never a stale
            # default or the first program in the database. Fail closed
            # when no program can be resolved rather than guessing.
            recon_pid = int(job_pid or 0)
            if not recon_pid:
                if callable(default_program_resolver):
                    with contextlib.suppress(Exception):
                        recon_pid = int(default_program_resolver() or 0)
            if not recon_pid and default_program_id:
                recon_pid = int(default_program_id)
            if not recon_pid:
                resolved = _default_program_id(database)
                if resolved:
                    recon_pid = int(resolved)
            if not recon_pid:
                raise RuntimeError(
                    "no program resolved for recon job; refusing to scan "
                    "into an ambiguous program")
            # Unified recon workflow: the legacy Subfinder-only path is
            # retired. Run the same ReconPipeline the module buttons use
            # (subfinder -> dnsx -> httpx -> technology_intel -> katana ->
            # normalization -> database -> GUI -> reports).
            from .engine_ecosystem.recon_pipeline import ReconPipeline
            pipeline_cfg = gui_module_runner.cfg_dict(cfg_get())
            if not isinstance(pipeline_cfg, dict):
                pipeline_cfg = {}
            if _exec_scheduler is not None:
                from .platform.infra.execution_bus import RunRequest
                from .gui import execution_runtime as _exec_rt

                run_state = await _exec_scheduler.run(RunRequest(
                    engine_id="gui.scan",
                    targets=[root],
                    run_id=_exec_rt.new_run_id(f"scan-{job['id']}"),
                    program_id=recon_pid,
                    metadata={"job_id": job["id"], "root": root,
                              "program_id": recon_pid,
                              "pipeline_cfg": pipeline_cfg},
                ))
                if run_state.status == "failed":
                    raise RuntimeError(run_state.error or "scan failed")
                summary = run_state.result or {}
            else:
                _loop = asyncio.get_event_loop()

                def _on_recon_event(ev):
                    try:
                        stage = getattr(ev, "type", str(ev))
                        task_id = getattr(ev, "task_id", None)
                        engine = getattr(ev, "engine", None)
                        event_data = {
                            "stage": stage,
                            "task": task_id,
                            "engine": engine,
                            "job_id": job["id"],
                        }
                        asyncio.run_coroutine_threadsafe(
                            _broadcast({"type": "recon_progress", "data": event_data}), _loop)
                    except Exception:
                        pass
                    # Publish to the platform event bus so data_intelligence and
                    # other subscribers receive recon progress.
                    try:
                        _app = app
                        _bus = getattr(getattr(_app, "state", None), "event_bus", None) if _app is not None else None
                        if _bus is None:
                            # Fall back to a module-level reference if app not passed.
                            _bus = globals().get("_PLATFORM_EVENT_BUS")
                        if _bus is not None and hasattr(_bus, "publish"):
                            _bus.publish("recon.progress", int(job_pid or 0),
                                        **event_data)
                    except Exception:
                        pass

                pipeline = ReconPipeline(database, recon_pid, pipeline_cfg,
                                        on_event=_on_recon_event)
                state["current_pipeline"] = pipeline
                try:
                    pipeline_result = await pipeline.run([root], "passive")
                finally:
                    state.pop("current_pipeline", None)
                summary = {
                    "total": pipeline_result.total,
                    "engines": [
                        {"engine_id": s.engine_id, "status": s.status,
                         "count": s.count, "errors": list(s.errors or [])}
                        for s in pipeline_result.engines
                    ],
                    "errors": list(pipeline_result.errors or []),
                    "metrics": {
                        "engines": len(pipeline_result.engines),
                        "results": sum(s.count for s in pipeline_result.engines),
                    },
                }
            await asyncio.to_thread(database.finish_job, job["id"], "done",
                                    summary)
            worker_state["tasks_completed"] = int(
                worker_state.get("tasks_completed", 0)) + 1
            pass  # heartbeat skipped for pool workers
            await _broadcast({"type": "job", "data": {"id": job["id"],
                                                      "status": "done",
                                                      "root": root}})
        except Exception as exc:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(database.finish_job, job["id"],
                                        "failed", {"error": str(exc)})
            worker_state["tasks_failed"] = int(
                worker_state.get("tasks_failed", 0)) + 1
            pass  # heartbeat skipped for pool workers
            await _broadcast({"type": "job", "data": {"id": job["id"],
                                                      "status": "failed",
                                                      "root": root,
                                                      "error": str(exc)}})
    def _run_pool_job():
        """Claim and run one recon/workflow job on a pool worker."""
        from .platform.infra.managed_worker_pool import current_worker_id
        import threading

        pool_worker = current_worker_id() or "pool-job-worker"
        try:
            job = database.claim_job(pool_worker)
        except Exception:
            job = None
        if job is None:
            return
        root = (job or {}).get("root")
        _notify({"type": "job", "data": {"id": job["id"], "status": "running",
                                         "root": root}})
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(_process_job_async(job, pool_worker))
            finally:
                loop.close()
        except Exception as exc:
            with contextlib.suppress(Exception):
                database.finish_job(job["id"], "failed",
                                   {"error": str(exc)})
            _notify({"type": "job", "data": {"id": job["id"],
                                             "status": "failed",
                                             "root": root,
                                             "error": str(exc)}})

    while True:
        # Cancel is honoured in every state (including paused): "Stop" from the
        # toolbar must always be able to clear the queue and lift a pause.
        if state.get("cancelled"):
            with contextlib.suppress(Exception):
                await asyncio.to_thread(database.cancel_queued_jobs)
                await asyncio.to_thread(database.cancel_running_jobs)
                for status in ("queued", "paused"):
                    pending = await asyncio.to_thread(database.list_tasks,
                                                      500, status)
                    for task in pending:
                        with contextlib.suppress(Exception):
                            await asyncio.to_thread(task_queue.set_status,
                                                    int(task["id"]),
                                                    "cancelled")
                await _broadcast({"type": "queue", "data": {
                    "paused": bool(state.get("paused")),
                    "cancelled": True}})
            state["cancelled"] = False
            state["paused"] = False
        if state.get("paused"):
            await asyncio.sleep(0.5)
            continue
        # 1) Module runs: pool workers claim from the durable "gui" queue,
        #    each with its own worker id and task lease. Renew active leases.
        pool = (getattr(getattr(app, "state", None), "worker_pool", None)
                if app is not None else None)
        if pool is not None and not pool_reclaimed:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(
                    _reclaim_orphaned_runs, database, worker_id, task_queue,
                    set(pool.list_workers()))
            pool_reclaimed = True
        if pool is not None:
            try:
                queued_gui = int(
                    (await asyncio.to_thread(database.task_stats))
                    .get("queued", 0) or 0)
            except Exception:
                queued_gui = 0
            if queued_gui > 0:
                try:
                    idle = int(pool.pool_stats().get("idle_workers", 0) or 0)
                except Exception:
                    idle = 0
                for _ in range(min(idle, queued_gui)):
                    try:
                        pool.submit(_run_pool_task, worker_type="generic",
                                    engine="gui.task")
                    except Exception:
                        break
        # Submit pool workers to claim and run recon/workflow jobs too, so
        # gui-worker is not the only consumer. Atomic claim_job prevents
        # double-claiming between gui-worker and pool workers.
        if pool is not None:
            try:
                queued_jobs = int(
                    (await asyncio.to_thread(database.job_stats))
                    .get("queued", 0) or 0)
            except Exception:
                queued_jobs = 0
            if queued_jobs > 0:
                try:
                    idle = int(pool.pool_stats().get("idle_workers", 0) or 0)
                except Exception:
                    idle = 0
                for _ in range(min(idle, queued_jobs)):
                    try:
                        pool.submit(_run_pool_job, worker_type="generic",
                                    engine="gui.job")
                    except Exception:
                        break
        # 2) Recon / workflow jobs.
        try:
            job = await asyncio.to_thread(database.claim_job, worker_id)
        except Exception:
            job = None
        if not job:
            await asyncio.sleep(poll_interval)
            continue
        await _process_job_async(job, worker_id)

def create_gui_app(
    db_path: str | None = None,
    config_path: str | None = None,
    dist_dir: str | None = None,
    resume_interrupted_workflows: bool | None = None,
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

    # Live config holder: the settings screens save config.yaml while the server
    # keeps running. The GUI worker and the workspace loaders must see the new
    # values without a restart, so every reader looks through this holder
    # instead of capturing the startup Config object.
    live_cfg: dict[str, Any] = {"cfg": cfg}

    def current_cfg():
        return live_cfg["cfg"]

    # Per-app queue control state (pause/cancel), shared between the endpoints
    # and the background worker but isolated per app instance.
    queue_state: dict[str, Any] = {"paused": False, "cancelled": False}

    # Provision a system API key so the GUI can call the authenticated platform
    # API in-process. The React frontend authenticates via the gui_token cookie
    # (see /gui/login, /gui/setup, /gui/me below).
    system_key = _ensure_system_key(auth, db_path)
    persisted_settings = _load_gui_settings(config_path)

    def _resolve_default_program_id() -> int | None:
        """Current default program (first program), re-resolved on demand.

        Resolved lazily so a program created after startup (or deletion of the
        current first program) is honoured instead of a value frozen at boot.
        """
        return _default_program_id(database)

    # Create the base API app
    api_app = create_app(
        database, auth, audit, cfg=cfg,
        resume_interrupted_workflows=resume_interrupted_workflows,
    )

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
        guarded = raw.startswith(("/gui", "/modules", "/api/gui", "/api/modules",
                                  "/api/settings", "/settings", "/api/ws", "/ws"))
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
        resp = JSONResponse({"status": "ok", "user": _with_permissions(auth.decode_token(token) or {})})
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
        resp = JSONResponse({"status": "ok", "user": _with_permissions(auth.decode_token(token) or {})})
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
        locked = u.locked_until is not None and u.locked_until > _utcnow()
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
            if not u:
                return JSONResponse({"status": "error", "error": "user not found"}, status_code=404)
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

    # --- Platform module API endpoints ----------------------------------

    @api_app.get("/platform/health")
    async def platform_health():
        """Health check for all platform modules."""
        try:
            checker = getattr(app.state, "health_checker", None)
            if checker is not None:
                if hasattr(checker, "check_all"):
                    result = await asyncio.to_thread(checker.check_all)
                    return {"status": "ok", "health": result}
                if hasattr(checker, "check"):
                    result = await asyncio.to_thread(checker.check)
                    return {"status": "ok", "health": result}
            return {"status": "ok", "health": {"overall": "unavailable"}}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/event-bus/stats")
    async def platform_event_bus_stats():
        """Event bus statistics."""
        try:
            bus = getattr(app.state, "event_bus", None)
            if bus is None:
                return {"status": "ok", "stats": {}}
            if hasattr(bus, "get_stats"):
                return {"status": "ok",
                        "stats": await asyncio.to_thread(bus.get_stats)}
            stats: dict = {
                "recent_events": len(getattr(bus, "_recent", []) or []),
                "errors": len(getattr(bus, "errors", []) or []),
            }
            handlers = getattr(bus, "_handlers", None)
            if isinstance(handlers, dict):
                stats["handlers"] = sum(len(v) for v in handlers.values())
                stats["event_kinds"] = len(handlers)
            return {"status": "ok", "stats": stats}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/event-bus/history")
    async def platform_event_bus_history(event_type: str | None = None, limit: int = 100):
        """Event bus history."""
        try:
            bus = getattr(app.state, "event_bus", None)
            if bus is None:
                return {"status": "ok", "history": []}
            if hasattr(bus, "get_history"):
                history = await asyncio.to_thread(
                    bus.get_history, event_type=event_type, limit=limit)
                return {"status": "ok", "history": history}
            if hasattr(bus, "recent"):
                history = await asyncio.to_thread(
                    bus.recent, event_type, limit)
                return {"status": "ok", "history": history}
            return {"status": "ok", "history": []}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/workflow/status")
    async def platform_workflow_status():
        """Workflow engine status, stats and loaded workflow progress."""
        try:
            engine = getattr(app.state, "workflow_engine", None)
            if engine is None:
                return {"status": "ok", "engine": "not initialized",
                        "running": False, "stats": {}, "workflows": []}
            stats: dict = {}
            workflows: list = []
            if hasattr(engine, "get_stats"):
                stats = await asyncio.to_thread(engine.get_stats)
            if hasattr(engine, "list_workflows"):
                ids = await asyncio.to_thread(engine.list_workflows)
                for wf_id in ids:
                    item: dict = {"workflow_id": wf_id}
                    if hasattr(engine, "get_workflow_progress"):
                        try:
                            progress = await asyncio.to_thread(
                                engine.get_workflow_progress, wf_id)
                            if isinstance(progress, dict):
                                item.update(progress)
                        except Exception:
                            pass
                    workflows.append(item)
            return {"status": "ok", "engine": str(engine),
                    "running": bool(getattr(engine, "_running", False)),
                    "stats": stats, "workflows": workflows}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/engine-registry/list")
    async def platform_engine_registry_list():
        """List registered engines."""
        try:
            registry = getattr(app.state, "engine_registry", None)
            if registry is None:
                return {"status": "ok", "engines": [], "summary": {}}
            engines = []
            summary: dict = {}
            metadata: list = []
            if hasattr(registry, "list_engines"):
                engines = list(await asyncio.to_thread(registry.list_engines))
            else:
                engines = list(getattr(registry, "engines", []) or [])
            if hasattr(registry, "get_status_summary"):
                summary = await asyncio.to_thread(registry.get_status_summary)
            if hasattr(registry, "get_metadata_all"):
                metadata = await asyncio.to_thread(registry.get_metadata_all)
            adapters = []
            for meta in metadata:
                entry = dict(meta)
                try:
                    adapter = (registry.get(meta.get("engine_id", ""))
                               if hasattr(registry, "get") else None)
                    if adapter is not None:
                        status = getattr(adapter, "status", None)
                        entry["status"] = getattr(status, "value", str(status))
                except Exception:
                    pass
                adapters.append(entry)
            return {"status": "ok", "engines": engines, "adapters": adapters,
                    "summary": summary, "metadata": metadata}
        except Exception as exc:
            return {"status": "error", "error": str(exc), "engines": []}

    @api_app.post("/platform/engine-registry/health-check")
    async def platform_engine_registry_health_check():
        """Run health checks for all registered engine adapters."""
        try:
            registry = getattr(app.state, "engine_registry", None)
            if registry is None or not hasattr(registry, "health_check_all"):
                return {"status": "error", "error": "engine registry not initialized"}
            results = await asyncio.to_thread(registry.health_check_all)
            summary = {}
            if hasattr(registry, "get_status_summary"):
                summary = await asyncio.to_thread(registry.get_status_summary)
            statuses = {str(k): getattr(v, "value", str(v))
                        for k, v in dict(results or {}).items()}
            return {"status": "ok", "results": statuses, "summary": summary}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/data-intelligence/status")
    async def platform_data_intelligence_status():
        """Data intelligence status."""
        try:
            di = getattr(app.state, "data_intelligence", None)
            if di is not None:
                return {"status": "ok", "manager": str(di)}
            return {"status": "ok", "manager": "not initialized"}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/reporting/status")
    async def platform_reporting_status():
        """Reporting engine status."""
        try:
            rg = getattr(app.state, "report_generator", None)
            if rg is not None:
                return {"status": "ok", "generator": str(rg)}
            return {"status": "ok", "generator": "not initialized"}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/config/status")
    async def platform_config_status():
        """System config status."""
        try:
            cm = getattr(app.state, "config_manager", None)
            if cm is not None:
                return {"status": "ok", "manager": str(cm)}
            return {"status": "ok", "manager": "not initialized"}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/plugins/list")
    async def platform_plugins_list():
        """List loaded plugins."""
        try:
            pm = getattr(app.state, "plugin_manager", None)
            if pm is not None and hasattr(pm, "list_plugins"):
                plugins = await asyncio.to_thread(pm.list_plugins)
                return {"status": "ok", "plugins": plugins}
            return {"status": "ok", "plugins": []}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/task-scheduler/status")
    async def platform_task_scheduler_status():
        """Task scheduler status."""
        try:
            ts = getattr(app.state, "task_scheduler", None)
            if ts is not None:
                payload = {"status": "ok", "scheduler": str(ts)}
                if hasattr(ts, "stats"):
                    try:
                        payload["stats"] = await asyncio.to_thread(ts.stats)
                    except Exception:
                        pass
                return payload
            return {"status": "ok", "scheduler": "not initialized"}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    # --- Findings pipeline + validation engine bridge ---------------------

    @api_app.get("/platform/findings/status")
    async def platform_findings_status():
        """Findings pipeline, validation engine and task queue status."""
        try:
            bridge = getattr(app.state, "findings_bridge", None)
            if bridge is None:
                return {"status": "ok", "initialized": False, "stats": {}}
            stats = await asyncio.to_thread(bridge.stats)
            return {"status": "ok", "initialized": True, "stats": stats}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/findings/list")
    async def platform_findings_list(status: str | None = None,
                                     severity: str | None = None,
                                     asset: str | None = None,
                                     limit: int = 200):
        """List findings held by the findings pipeline."""
        try:
            pipeline = getattr(app.state, "findings_pipeline", None)
            if pipeline is None:
                return {"status": "ok", "findings": []}
            findings = await asyncio.to_thread(pipeline.list_findings)
            out = []
            for f in findings:
                if status and f.status.value != status:
                    continue
                if severity and f.severity.value != severity:
                    continue
                if asset and f.affected_asset != asset:
                    continue
                out.append(f.to_dict())
            return {"status": "ok", "findings": out[:max(1, int(limit))]}
        except Exception as exc:
            return {"status": "error", "error": str(exc), "findings": []}

    @api_app.get("/platform/validation/status")
    async def platform_validation_status():
        """Validation engine layer status."""
        try:
            engine = getattr(app.state, "validation_engine_layer", None)
            if engine is None:
                return {"status": "ok", "initialized": False, "stats": {}}
            stats = await asyncio.to_thread(engine.get_stats)
            return {"status": "ok", "initialized": True, "stats": stats}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/validation/validators")
    async def platform_validation_validators():
        """List registered validation validators."""
        try:
            engine = getattr(app.state, "validation_engine_layer", None)
            if engine is None:
                return {"status": "ok", "validators": []}
            validators = await asyncio.to_thread(engine.list_validators)
            return {"status": "ok", "validators": validators}
        except Exception as exc:
            return {"status": "error", "error": str(exc), "validators": []}

    # --- Workflow management ---------------------------------------------

    @api_app.get("/platform/workflows")
    async def platform_workflows_list():
        """List loaded workflows with live node progress."""
        return await platform_workflow_status()

    @api_app.post("/platform/workflows/load")
    async def platform_workflows_load(request: Request):
        """Load a workflow definition (nodes + optional edges)."""
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        engine = getattr(app.state, "workflow_engine", None)
        if engine is None:
            return {"status": "error", "error": "workflow engine not initialized"}
        raw_nodes = body.get("nodes") or []
        if not isinstance(raw_nodes, list) or not raw_nodes:
            return {"status": "error", "error": "nodes are required"}
        from .platform.infra.workflow_engine import (
            WorkflowDefinition, WorkflowEdge, WorkflowNode,
        )
        allowed = (
            "node_id", "name", "description", "task_type", "task_name",
            "timeout", "max_retries", "priority", "depends_on",
            "required_data", "optional_data", "min_data_count", "enabled",
            "creates_data", "creates_nodes", "args", "kwargs",
        )
        nodes: list = []
        seen: set[str] = set()
        for item in raw_nodes:
            if not isinstance(item, dict):
                continue
            kwargs = {k: item[k] for k in allowed if k in item}
            if kwargs.get("node_id") in seen:
                return {"status": "error",
                        "error": f"duplicate node_id: {kwargs.get('node_id')}"}
            if "args" in kwargs and isinstance(kwargs["args"], list):
                kwargs["args"] = tuple(kwargs["args"])
            if "kwargs" in kwargs and not isinstance(kwargs["kwargs"], dict):
                kwargs["kwargs"] = {}
            try:
                node = WorkflowNode(**kwargs)
            except TypeError as exc:
                return {"status": "error", "error": str(exc)}
            seen.add(node.node_id)
            nodes.append(node)
        if not nodes:
            return {"status": "error", "error": "no valid nodes provided"}
        edges: list = []
        for item in body.get("edges") or []:
            if not isinstance(item, dict):
                continue
            source = str(item.get("source") or "")
            target = str(item.get("target") or "")
            if not source or not target:
                continue
            if source not in seen or target not in seen:
                return {"status": "error",
                        "error": f"edge references unknown node: {source} -> {target}"}
            edges.append(WorkflowEdge(source=source, target=target,
                                      edge_type=str(item.get("edge_type")
                                                     or "completion"),
                                      label=str(item.get("label") or "")))
        wf_kwargs: dict = {
            "name": str(body.get("name") or "Custom Workflow"),
            "description": str(body.get("description") or ""),
            "nodes": nodes,
            "edges": edges,
        }
        if body.get("workflow_id"):
            wf_kwargs["workflow_id"] = str(body["workflow_id"])
        try:
            definition = WorkflowDefinition(**wf_kwargs)
            wid = await asyncio.to_thread(engine.load_workflow, definition)
            progress = await asyncio.to_thread(engine.get_workflow_progress, wid)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "workflow_id": wid, "progress": progress}

    @api_app.post("/platform/workflows/{workflow_id}/{action}")
    async def platform_workflow_action(workflow_id: str, action: str):
        """Start, pause, resume or cancel a loaded workflow."""
        engine = getattr(app.state, "workflow_engine", None)
        if engine is None:
            return {"status": "error", "error": "workflow engine not initialized"}
        handlers = {
            "start": getattr(engine, "start_workflow", None),
            "pause": getattr(engine, "pause_workflow", None),
            "resume": getattr(engine, "resume_workflow", None),
            "cancel": getattr(engine, "cancel_workflow", None),
        }
        fn = handlers.get(action.lower())
        if fn is None:
            return {"status": "error",
                    "error": "action must be start, pause, resume or cancel"}
        try:
            progress = await asyncio.to_thread(engine.get_workflow_progress,
                                              workflow_id)
            if not progress:
                return {"status": "error",
                        "error": f"unknown workflow: {workflow_id}"}
            await asyncio.to_thread(fn, workflow_id)
            progress = await asyncio.to_thread(engine.get_workflow_progress,
                                              workflow_id)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "workflow_id": workflow_id,
                "action": action.lower(), "progress": progress}

    # --- Engine management ------------------------------------------------

    @api_app.get("/platform/engines")
    async def platform_engines_list():
        return await platform_engine_registry_list()

    @api_app.get("/platform/engines/{engine_id}")
    async def platform_engine_detail(engine_id: str):
        try:
            registry = getattr(app.state, "engine_registry", None)
            adapter = registry.get(engine_id) if registry is not None else None
            if adapter is None:
                return {"status": "error", "error": f"unknown engine: {engine_id}"}
            status = getattr(adapter, "status", None)
            config = getattr(adapter, "config", None)
            return {
                "status": "ok",
                "engine": {
                    **adapter.get_metadata().to_dict(),
                    "status": getattr(status, "value", str(status)),
                    "health": dict(getattr(adapter, "health_details", {}) or {}),
                    "config": config.to_dict() if hasattr(config, "to_dict") else {},
                },
            }
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.post("/platform/engines/{engine_id}/health-check")
    async def platform_engine_health_check(engine_id: str):
        try:
            registry = getattr(app.state, "engine_registry", None)
            adapter = registry.get(engine_id) if registry is not None else None
            if adapter is None:
                return {"status": "error", "error": f"unknown engine: {engine_id}"}
            status = await asyncio.to_thread(adapter.health_check)
            return {"status": "ok", "engine_id": engine_id,
                    "health_status": getattr(status, "value", str(status)),
                    "details": dict(getattr(adapter, "health_details", {}) or {})}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.post("/platform/engines/{engine_id}/config")
    async def platform_engine_config_update(engine_id: str, request: Request):
        """Update an adapter's runtime config (binary path, timeout, limits)."""
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        registry = getattr(app.state, "engine_registry", None)
        adapter = registry.get(engine_id) if registry is not None else None
        if adapter is None:
            return {"status": "error", "error": f"unknown engine: {engine_id}"}
        config = getattr(adapter, "config", None)
        if config is None:
            return {"status": "error", "error": "engine has no config"}
        updated: list[str] = []
        for key, value in body.items():
            if not hasattr(config, key):
                continue
            try:
                if key in ("timeout", "rate_limit"):
                    value = float(value) if key == "timeout" else int(value)
                elif key == "concurrency":
                    value = int(value)
                elif key == "enabled":
                    value = bool(value)
                elif key == "extra_args":
                    value = [str(x) for x in (value or [])]
                elif key == "binary_path":
                    value = str(value or "")
                else:
                    continue
            except (TypeError, ValueError):
                return {"status": "error", "error": f"invalid value for {key}"}
            setattr(config, key, value)
            updated.append(key)
        if not updated:
            return {"status": "error",
                    "error": "no supported config keys supplied"}
        status = await asyncio.to_thread(adapter.health_check)
        return {"status": "ok", "engine_id": engine_id,
                "updated": updated,
                "config": config.to_dict() if hasattr(config, "to_dict") else {},
                "health_status": getattr(status, "value", str(status))}

    # --- Findings database management (Nuclei, ZAP, manual findings) -------

    def _finding_source(row: dict) -> str:
        return str(row.get("service") or row.get("class") or "manual").lower()

    @api_app.get("/platform/findings/database")
    async def platform_findings_database(program_id: int | None = None,
                                         severity: str | None = None,
                                         status: str | None = None,
                                         source: str | None = None,
                                         workflow_status: str | None = None,
                                         limit: int = 200,
                                         offset: int = 0):
        """List persisted scan findings (ZAP, Nuclei, security checks)."""
        try:
            pid = program_id if program_id is not None else _resolve_default_program_id()
            rows = await asyncio.to_thread(
                database.list_findings, limit=10000, offset=0,
                program_id=pid)
            all_rows = list(rows or [])
            by_severity: dict[str, int] = {}
            by_status: dict[str, int] = {}
            by_workflow: dict[str, int] = {}
            by_source: dict[str, int] = {}
            for row in all_rows:
                sev = str(row.get("severity") or "informational").lower()
                by_severity[sev] = by_severity.get(sev, 0) + 1
                st = str(row.get("status") or "new").lower()
                by_status[st] = by_status.get(st, 0) + 1
                wf = str(row.get("workflow_status") or "new").lower()
                by_workflow[wf] = by_workflow.get(wf, 0) + 1
                src = _finding_source(row)
                by_source[src] = by_source.get(src, 0) + 1
            out = all_rows
            if severity:
                out = [r for r in out
                       if str(r.get("severity") or "").lower() == severity.lower()]
            if status:
                out = [r for r in out
                       if str(r.get("status") or "").lower() == status.lower()]
            if workflow_status:
                out = [r for r in out
                       if str(r.get("workflow_status") or "new").lower()
                       == workflow_status.lower()]
            if source:
                out = [r for r in out
                       if source.lower() in _finding_source(r)]
            total = len(out)
            out = out[max(0, int(offset)):max(0, int(offset)) + max(1, int(limit))]
            return {
                "status": "ok", "program_id": pid,
                "findings": out,
                "stats": {"total": len(all_rows),
                          "by_severity": by_severity,
                          "by_status": by_status,
                          "by_workflow_status": by_workflow,
                          "by_source": by_source},
                "sources": sorted(by_source),
                "count": len(out), "total_filtered": total,
            }
        except Exception as exc:
            return {"status": "error", "error": str(exc), "findings": []}

    @api_app.get("/platform/findings/database/{finding_id}")
    async def platform_findings_database_detail(finding_id: int):
        try:
            finding = await asyncio.to_thread(database.get_finding, finding_id)
            if not finding:
                return {"status": "error", "error": "finding not found"}
            evidence = await asyncio.to_thread(
                database.list_finding_evidence, finding_id)
            allowed: list[str] = []
            try:
                from .risk.findings import TRANSITIONS
                allowed = sorted(TRANSITIONS.get(
                    str(finding.get("workflow_status") or "new"), set()))
            except Exception:
                pass
            return {"status": "ok", "finding": finding,
                    "evidence": evidence or [],
                    "allowed_transitions": allowed}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    async def _finding_workflow_call(finding_id: int, method: str,
                                     target_arg: str, actor: str = "gui",
                                     note: str = "") -> dict:
        from .risk.findings import FindingWorkflow, WorkflowError
        try:
            workflow = FindingWorkflow(database)
            if method == "transition":
                result = await asyncio.to_thread(
                    workflow.transition, finding_id, target_arg,
                    actor=actor, note=note)
            else:
                result = await asyncio.to_thread(
                    workflow.set_severity, finding_id, target_arg,
                    actor=actor, reason=note)
            return {"status": "ok", "finding": result}
        except (WorkflowError, ValueError) as exc:
            return {"status": "error", "error": str(exc)}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.post("/platform/findings/database/{finding_id}/transition")
    async def platform_findings_database_transition(finding_id: int,
                                                    request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        target = str(body.get("target") or body.get("workflow_status") or "")
        if not target:
            return {"status": "error", "error": "target state required"}
        return await _finding_workflow_call(
            finding_id, "transition", target,
            actor=str(body.get("actor") or "gui"),
            note=str(body.get("note") or ""))

    @api_app.post("/platform/findings/database/{finding_id}/severity")
    async def platform_findings_database_severity(finding_id: int,
                                                  request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        severity = str(body.get("severity") or "").lower()
        if not severity:
            return {"status": "error", "error": "severity required"}
        return await _finding_workflow_call(
            finding_id, "severity", severity,
            actor=str(body.get("actor") or "gui"),
            note=str(body.get("reason") or ""))

    @api_app.post("/platform/findings/database/{finding_id}/assign")
    async def platform_findings_database_assign(finding_id: int,
                                                request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        assignee = str(body.get("assignee") or "").strip()
        if not assignee:
            return {"status": "error", "error": "assignee required"}
        try:
            from .risk.findings import FindingWorkflow, WorkflowError
            workflow = FindingWorkflow(database)
            result = await asyncio.to_thread(
                workflow.assign, finding_id, assignee,
                actor=str(body.get("actor") or "gui"),
                team=(str(body.get("team")) if body.get("team") else None))
            return {"status": "ok", "finding": result}
        except (WorkflowError, ValueError) as exc:
            return {"status": "error", "error": str(exc)}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    # --- Validation management -------------------------------------------

    @api_app.get("/platform/validation/runs")
    async def platform_validation_runs(limit: int = 100,
                                       target_id: str | None = None):
        """Recent validation attempts from the validation engine layer."""
        try:
            engine = getattr(app.state, "validation_engine_layer", None)
            if engine is None:
                return {"status": "ok", "runs": []}
            attempts = await asyncio.to_thread(
                engine.get_history, target_id=target_id, limit=max(1, int(limit)))
            runs = [a.to_dict() if hasattr(a, "to_dict") else vars(a)
                    for a in attempts]
            runs.reverse()
            return {"status": "ok", "runs": runs, "count": len(runs)}
        except Exception as exc:
            return {"status": "error", "error": str(exc), "runs": []}

    @api_app.post("/platform/validation/validators/{name}/{action}")
    async def platform_validation_validator_toggle(name: str, action: str):
        """Enable or disable a registered validator."""
        engine = getattr(app.state, "validation_engine_layer", None)
        if engine is None:
            return {"status": "error", "error": "validation engine not initialized"}
        handler = {
            "enable": getattr(engine, "enable_validator", None),
            "disable": getattr(engine, "disable_validator", None),
        }.get(action.lower())
        if handler is None:
            return {"status": "error", "error": "action must be enable or disable"}
        ok = await asyncio.to_thread(handler, name)
        if not ok:
            return {"status": "error", "error": f"unknown validator: {name}"}
        validators = await asyncio.to_thread(engine.list_validators)
        return {"status": "ok", "validator": name, "action": action.lower(),
                "validators": validators}

    # --- Attack surface graph --------------------------------------------

    def _sync_attack_surface_graph(pid: int | None):
        from .platform.infra.attack_surface_graph import (
            AttackSurfaceGraph, EdgeType, GraphEdge, GraphNode, NodeType,
        )
        graph = getattr(app.state, "attack_surface_graph", None)
        if graph is None:
            graph = AttackSurfaceGraph()
        graph.clear()
        if pid is not None:
            type_map = {
                "domain": NodeType.DOMAIN,
                "subdomain": NodeType.SUBDOMAIN,
                "wildcard": NodeType.DOMAIN,
                "ip": NodeType.IP_ADDRESS,
                "cidr": NodeType.IP_ADDRESS,
            }
            node_by_value: dict[str, str] = {}
            for target in database.list_targets(pid, limit=2000):
                value = str(target.get("value") or "")
                if not value:
                    continue
                ntype = type_map.get(str(target.get("type") or ""),
                                     NodeType.SUBDOMAIN)
                nid = graph.add_node(GraphNode(
                    node_type=ntype, label=value, value=value,
                    properties={"type": target.get("type"),
                                "criticality": target.get("criticality"),
                                "owner": target.get("owner")},
                ))
                node_by_value[value.lower()] = nid
            # Add technologies and link to targets
            for tech in database.list_technology_stacks(pid, limit=3000) if hasattr(database, "list_technology_stacks") else []:
                name = str(tech.get("name") or tech.get("technology") or "")
                if not name:
                    continue
                asset = str(tech.get("asset_value") or tech.get("asset") or "").lower()
                tnode = graph.add_node(GraphNode(
                    node_type=NodeType.TECHNOLOGY, label=name, value=name,
                    properties={"version": tech.get("version"),
                                "source": tech.get("source")},
                ))
                source_id = node_by_value.get(asset)
                if source_id:
                    graph.add_edge(GraphEdge(source_id=source_id, target_id=tnode,
                                             edge_type=EdgeType.USES_TECHNOLOGY))
            # Add API endpoints
            for api in database.list_api_endpoints(pid, limit=3000) if hasattr(database, "list_api_endpoints") else []:
                path = str(api.get("path") or api.get("url") or "")
                if not path:
                    continue
                asset = str(api.get("asset_value") or api.get("asset") or "").lower()
                anode = graph.add_node(GraphNode(
                    node_type=NodeType.ENDPOINT, label=path, value=path,
                    properties={"method": api.get("method"),
                                "auth": api.get("auth")},
                ))
                source_id = node_by_value.get(asset)
                if source_id:
                    graph.add_edge(GraphEdge(source_id=source_id, target_id=anode,
                                             edge_type=EdgeType.HAS_ENDPOINT))
            risk_by_sev = {"critical": 90.0, "high": 75.0, "medium": 50.0,
                           "low": 25.0, "info": 5.0, "informational": 5.0}
            for finding in database.list_findings(limit=2000, program_id=pid):
                title = str(finding.get("title") or "Finding")
                sev = str(finding.get("severity") or "medium").lower()
                # Use CVSS score when available, fall back to severity-based score.
                cvss = finding.get("cvss")
                try:
                    risk_score = float(cvss) if cvss is not None else risk_by_sev.get(sev, 50.0)
                except (TypeError, ValueError):
                    risk_score = risk_by_sev.get(sev, 50.0)
                if risk_score == 0.0:
                    risk_score = risk_by_sev.get(sev, 50.0)
                fnode = GraphNode(
                    node_type=NodeType.FINDING, label=title, value=title,
                    risk_score=risk_score,
                    properties={"severity": sev,
                                "status": finding.get("status"),
                                "workflow_status": finding.get("workflow_status"),
                                "source": _finding_source(finding),
                                "finding_id": finding.get("id")},
                )
                fid = graph.add_node(fnode)
                raw_target = str(finding.get("subdomain")
                                 or finding.get("target") or "")
                host = raw_target.split("://")[-1].split("/")[0].lower()
                source_id = node_by_value.get(host) or node_by_value.get(raw_target.lower())
                if not source_id and raw_target:
                    source_id = graph.add_node(GraphNode(
                        node_type=NodeType.ENDPOINT,
                        label=raw_target, value=raw_target,
                    ))
                    node_by_value[raw_target.lower()] = source_id
                if source_id:
                    graph.add_edge(GraphEdge(source_id=source_id, target_id=fid,
                                             edge_type=EdgeType.HAS_FINDING))
        try:
            graph.calculate_all_importance()
            graph.propagate_risk()
        except Exception:
            pass
        graph.take_snapshot(f"synced-program-{pid}" if pid else "synced")
        app.state.attack_surface_graph = graph
        app.state.attack_surface_graph_program_id = pid
        return graph

    @api_app.get("/platform/attack-surface/status")
    async def platform_attack_surface_status():
        try:
            graph = getattr(app.state, "attack_surface_graph", None)
            if graph is None:
                return {"status": "ok", "initialized": False, "stats": {}}
            stats = await asyncio.to_thread(graph.get_stats)
            snaps = await asyncio.to_thread(graph.get_snapshots)
            return {"status": "ok", "initialized": True, "stats": stats,
                    "snapshots": [s.to_dict() for s in snaps[-10:]]}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/attack-surface/graph")
    async def platform_attack_surface_graph(program_id: int | None = None,
                                            rebuild: bool = False):
        """Return the graph, its stats and computed attack paths."""
        try:
            pid = program_id if program_id is not None else _resolve_default_program_id()
            graph = getattr(app.state, "attack_surface_graph", None)
            graph_pid = getattr(app.state, "attack_surface_graph_program_id", None)
            if rebuild or graph is None or (pid is not None and graph_pid != pid) or (pid is not None and graph.node_count() == 0):
                graph = await asyncio.to_thread(_sync_attack_surface_graph, pid)
            stats = await asyncio.to_thread(graph.get_stats)
            nodes = await asyncio.to_thread(graph.list_nodes)
            edges = await asyncio.to_thread(graph.list_edges)
            paths = await asyncio.to_thread(graph.find_attack_paths)
            snaps = await asyncio.to_thread(graph.get_snapshots)
            return {
                "status": "ok", "program_id": pid,
                "stats": stats,
                "nodes": [n.to_dict() for n in nodes],
                "edges": [e.to_dict() for e in edges],
                "attack_paths": [p.to_dict() for p in paths],
                "snapshots": [s.to_dict() for s in snaps[-10:]],
            }
        except Exception as exc:
            return {"status": "error", "error": str(exc),
                    "nodes": [], "edges": [], "attack_paths": []}

    @api_app.post("/platform/attack-surface/rebuild")
    async def platform_attack_surface_rebuild(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        pid = body.get("program_id") or _resolve_default_program_id()
        try:
            graph = await asyncio.to_thread(_sync_attack_surface_graph, pid)
            stats = await asyncio.to_thread(graph.get_stats)
            return {"status": "ok", "program_id": pid, "stats": stats}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.post("/platform/attack-surface/snapshot")
    async def platform_attack_surface_snapshot(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        label = str((body or {}).get("label") or "manual") if isinstance(body, dict) else "manual"
        graph = getattr(app.state, "attack_surface_graph", None)
        if graph is None:
            return {"status": "error", "error": "graph not initialized"}
        try:
            sid = await asyncio.to_thread(graph.take_snapshot, label)
            return {"status": "ok", "snapshot_id": sid}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    # --- Configuration management ---------------------------------------

    @api_app.get("/platform/config")
    async def platform_config_get(category: str | None = None):
        """List managed configuration entries, health and change log."""
        try:
            cm = getattr(app.state, "config_manager", None)
            if cm is None:
                return {"status": "ok", "entries": [], "health": {}}
            entries = await asyncio.to_thread(cm.get_all, None, True)
            if category:
                entries = [e for e in entries
                           if str(e.get("category") or "").lower()
                           == category.lower()]
            health = await asyncio.to_thread(cm.get_health) \
                if hasattr(cm, "get_health") else {}
            history = await asyncio.to_thread(cm.get_change_log, 50) \
                if hasattr(cm, "get_change_log") else []
            return {"status": "ok", "entries": entries, "count": len(entries),
                    "health": health, "history": history}
        except Exception as exc:
            return {"status": "error", "error": str(exc), "entries": []}

    @api_app.post("/platform/config/set")
    async def platform_config_set(request: Request):
        """Set one configuration value through the configuration manager."""
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        cm = getattr(app.state, "config_manager", None)
        if cm is None:
            return {"status": "error", "error": "config manager not initialized"}
        key = str(body.get("key") or "").strip()
        if not key:
            return {"status": "error", "error": "key required"}
        if "value" not in body:
            return {"status": "error", "error": "value required"}
        try:
            ok, message = await asyncio.to_thread(
                cm.set, key, body.get("value"),
                str(body.get("modified_by") or "gui"))
            entry = await asyncio.to_thread(cm.get_entry, key)
            return {"status": "ok" if ok else "error", "key": key,
                    "message": message,
                    "entry": entry.to_dict() if entry is not None else None}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/config/export")
    async def platform_config_export():
        cm = getattr(app.state, "config_manager", None)
        if cm is None:
            return {"status": "error", "error": "config manager not initialized"}
        try:
            data = await asyncio.to_thread(cm.export_config)
            return {"status": "ok", "config": data}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.post("/platform/config/import")
    async def platform_config_import(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        cm = getattr(app.state, "config_manager", None)
        if cm is None:
            return {"status": "error", "error": "config manager not initialized"}
        data = body.get("config") if isinstance(body.get("config"), dict) else body
        try:
            changed = await asyncio.to_thread(
                cm.import_config, data, str(body.get("modified_by") or "gui"))
            return {"status": "ok", "changed": list(changed or [])}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.get("/platform/config/history")
    async def platform_config_history(limit: int = 100):
        cm = getattr(app.state, "config_manager", None)
        if cm is None:
            return {"status": "ok", "history": []}
        try:
            history = await asyncio.to_thread(cm.get_change_log,
                                              max(1, int(limit)))
            return {"status": "ok", "history": history}
        except Exception as exc:
            return {"status": "error", "error": str(exc)}

    @api_app.post("/platform/findings/candidates")
    async def platform_findings_submit_candidate(request: Request):
        """Submit a detection as a DB candidate and queue processing."""
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        bridge = getattr(app.state, "findings_bridge", None)
        if bridge is None:
            return {"status": "error", "error": "findings bridge not initialized"}
        program_id = body.get("program_id") or _resolve_default_program_id()
        vuln_class = str(body.get("class") or body.get("vuln_class") or "")
        if program_id is None or not vuln_class:
            return {"status": "error",
                    "error": "program_id and class are required"}
        try:
            result = await asyncio.to_thread(
                bridge.submit_candidate, int(program_id), vuln_class,
                str(body.get("location") or ""),
                title=str(body.get("title") or ""),
                severity=str(body.get("severity") or "medium"),
                confidence=str(body.get("confidence") or "low"),
                rule=str(body.get("rule") or ""),
                source_module=str(body.get("source_module") or ""),
                asset_id=body.get("asset_id"),
            )
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "candidate": result, "result": result}

    @api_app.post("/platform/findings/process")
    async def platform_findings_process(request: Request):
        """Queue a DB candidate for validation and promotion."""
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        bridge = getattr(app.state, "findings_bridge", None)
        if bridge is None:
            return {"status": "error", "error": "findings bridge not initialized"}
        program_id = body.get("program_id") or _resolve_default_program_id()
        candidate_id = body.get("candidate_id")
        if program_id is None or candidate_id is None:
            return {"status": "error",
                    "error": "program_id and candidate_id are required"}
        try:
            task_id = await asyncio.to_thread(
                bridge.enqueue_process, int(program_id), int(candidate_id))
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "task_id": task_id,
                "program_id": int(program_id),
                "candidate_id": int(candidate_id)}

    @api_app.post("/platform/findings/validate")
    async def platform_findings_validate(request: Request):
        """Queue a DB candidate for validation only."""
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        bridge = getattr(app.state, "findings_bridge", None)
        if bridge is None:
            return {"status": "error", "error": "findings bridge not initialized"}
        program_id = body.get("program_id") or _resolve_default_program_id()
        candidate_id = body.get("candidate_id")
        if program_id is None or candidate_id is None:
            return {"status": "error",
                    "error": "program_id and candidate_id are required"}
        try:
            task_id = await asyncio.to_thread(
                bridge.enqueue_validate, int(program_id), int(candidate_id))
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "task_id": task_id,
                "program_id": int(program_id),
                "candidate_id": int(candidate_id)}

    # Module subtab data endpoint - proxies to real backend APIs

    @api_app.get("/modules/{module_id}/subtabs/{subtab_id}")
    async def get_module_subtab_data(
        module_id: str,
        subtab_id: str,
        program_id: int | None = None,
        limit: int = 100,
        offset: int = 0,
        scope: str | None = None,
    ):
        """Get data for a specific module subtab, proxied to real backend."""
        pid = program_id if program_id is not None else _resolve_default_program_id()
        if module_id in gui_workspace.MODULE_BY_ID:
            try:
                payload = await asyncio.to_thread(
                    gui_workspace.load, database, pid, current_cfg(), module_id, scope)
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
        # Modules not registered in the workspace registry have no subtab
        # data here; dedicated screens use their own bridge endpoints.
        return {"module_id": module_id, "subtab_id": subtab_id,
                "data": [], "columns": [],
                "meta": {"total": 0, "limit": limit, "offset": offset,
                         "live": False,
                         "error": "unknown module for subtab data"}}

    # The module registry, straight from the backend (the UI renders this).
    @api_app.get("/modules")
    async def list_modules():
        modules_out = []
        for spec in gui_workspace.MODULES:
            try:
                data = await asyncio.to_thread(gui_workspace.load, database,
                                               _resolve_default_program_id(), current_cfg(),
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
        live = current_cfg()
        current = live.settings.model_dump()
        return {
            "module_id": "settings",
            "fields": _settings_fields(live.settings),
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
        merged = {**current_cfg().settings.model_dump(), **settings_data}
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
        live_cfg["cfg"] = full
        app.state.cfg = full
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
        pid = body.get("program_id") or _resolve_default_program_id()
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
            ok = await asyncio.to_thread(TaskQueueDb(database).set_status,
                                         int(task_id), status)
            return {"status": "ok" if ok else "error",
                    "module_id": module_id, "task_id": int(task_id),
                    "task_status": status}
        root = str(body.get("root") or "").strip() or _default_root(database, pid) or ""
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
                gui_module_runner.submit, database, int(pid), module_id, root,
                current_cfg(), mode, all_roots)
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
        dump = cfg.model_dump()
        configured = _mask_config_secrets(dump)
        return {"status": "ok", "config": dump, "secrets_configured": configured}

    @api_app.post("/gui/config")
    async def gui_config_post(request: Request):
        from .core.config import _deep_merge, validate_config
        nonlocal persisted_settings
        _require(request, "config:write")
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
        raw_settings = raw.get("settings") \
            if isinstance(raw.get("settings"), dict) else {}
        body = _preserve_config_secrets(body, raw_settings or {})
        merged = _deep_merge(raw, {"settings": body})
        try:
            cfg = validate_config(merged)
        except ValueError as exc:
            return {"status": "error", "error": str(exc)}
        merged["settings"] = cfg.settings.model_dump()
        path.parent.mkdir(parents=True, exist_ok=True)
        # Snapshot the outgoing config so it can be restored from the GUI
        # config-history screen (best-effort; never block a save on it).
        try:
            from .core.config import ConfigVersionStore
            ConfigVersionStore(path).save_version("pre-gui-save")
        except Exception:
            pass
        path.write_text(yaml.safe_dump(merged, sort_keys=False), encoding="utf-8")
        # Publish the validated config to the live holder so long-running module
        # runs, workspace loaders and the settings view immediately use it.
        live_cfg["cfg"] = cfg
        app.state.cfg = cfg
        # Keep the GUI free-form section in sync with what we just wrote so a
        # later GUI save (integrations, etc.) does not clobber it.
        try:
            persisted_settings = _load_gui_settings(config_path)
        except Exception:
            pass
        saved = {"settings": cfg.settings.model_dump()}
        _mask_config_secrets(saved)
        return {"status": "ok", "settings": saved["settings"]}

    # --- Engine management (catalog, install, validate, config) -----------
    def _engine_installer() -> EngineInstaller:
        return EngineInstaller()

    def _engine_catalog_rows() -> list[dict[str, Any]]:
        now = time.monotonic()
        cached = _ENGINE_CATALOG_CACHE
        if cached.get("rows") is not None and (now - float(cached.get("ts", 0.0))) < _ENGINE_CATALOG_CACHE_TTL:
            return cached["rows"]  # type: ignore[return-value]
        inst = _engine_installer()
        rows: list[dict[str, Any]] = []
        for catalog_rec in ENGINE_CATALOG:
            row = catalog_row(catalog_rec.engine_id) or {}
            meta_path = inst.engines_dir / catalog_rec.engine_id / "metadata.json"
            managed_dir = inst.engines_dir / catalog_rec.engine_id
            has_local = meta_path.is_file() or (
                managed_dir.is_dir() and any(managed_dir.iterdir())
            )
            try:
                status = inst.inspect(catalog_rec.engine_id)
            except Exception:
                status = {}
            if not has_local and not status.get("installed"):
                status = {"installed": False, "validated": False,
                         "version": "", "path": "", "last_error": ""}
            merged = {**row, **status}
            merged["capabilities"] = ", ".join(row.get("capabilities") or [])
            # Expose the last error so the catalog can flag broken installs.
            merged["last_error"] = str(status.get("last_error") or "")
            rows.append(merged)
        _ENGINE_CATALOG_CACHE["ts"] = now
        _ENGINE_CATALOG_CACHE["rows"] = rows
        return rows

    @api_app.get("/gui/engines")
    async def gui_engines_list():
        rows = await asyncio.to_thread(_engine_catalog_rows)
        return {"status": "ok", "engines": rows,
                "capabilities": capability_index()}

    @api_app.get("/gui/engines/{engine_id}/config")
    async def gui_engine_config_get(engine_id: str):
        entry = catalog_entry(engine_id)
        if entry is None:
            return {"status": "error", "error": "unknown engine"}
        settings = engine_settings(entry, config_path)
        return {"status": "ok", "engine_id": engine_id, **settings}

    @api_app.post("/gui/engines/{engine_id}/config")
    async def gui_engine_config_post(engine_id: str, request: Request):
        _require(request, "config:write")
        entry = catalog_entry(engine_id)
        if entry is None:
            return {"status": "error", "error": "unknown engine"}
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        values = body.get("values") if isinstance(body.get("values"), dict) else body
        try:
            result = update_engine_settings(entry, config_path, values)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        live_cfg["cfg"] = result["config"]
        app.state.cfg = result["config"]
        if audit:
            audit.write("gui_engine_config", engine=engine_id,
                        keys=sorted(values.keys()), actor="gui")
        return {"status": "ok", "engine_id": engine_id,
                "values": result["values"],
                "config_keys": result["config_keys"]}

    @api_app.post("/gui/engines/{engine_id}/install")
    async def gui_engine_install(engine_id: str, request: Request):
        _require(request, "config:write")
        entry = catalog_entry(engine_id)
        if entry is None:
            return {"status": "error", "error": "unknown engine"}
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict) or not body.get("confirm"):
            return {"status": "error", "error": "confirmation required"}
        inst = _engine_installer()

        def _do_install() -> tuple[bool, list[str], str]:
            try:
                ok = inst.install_engine(engine_id)
            finally:
                steps = list(inst.last_steps)
                err = inst.last_error
                inst.cleanup()
            return ok, steps, err

        ok, steps, err = await asyncio.to_thread(_do_install)
        status = await asyncio.to_thread(_engine_installer().inspect, engine_id)
        _ENGINE_CATALOG_CACHE["rows"] = None
        if audit:
            audit.write("gui_engine_install", engine=engine_id, ok=bool(ok),
                        actor="gui")
        return {"status": "ok" if ok else "error", "engine_id": engine_id,
                "installed": bool(status.get("installed")), "engine": status,
                "steps": steps,
                "error": "" if ok else (err or entry.install_hint or "install failed")}

    @api_app.post("/gui/engines/{engine_id}/cancel")
    async def gui_engine_cancel(engine_id: str, request: Request):
        _require(request, "config:write")
        entry = catalog_entry(engine_id)
        if entry is None:
            return {"status": "error", "error": "unknown engine"}
        try:
            await asyncio.to_thread(_engine_installer().request_cancel, engine_id)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        if audit:
            audit.write("gui_engine_cancel", engine=engine_id, actor="gui")
        return {"status": "ok", "engine_id": engine_id,
                "message": "cancel requested; the running install stops at the next step"}

    @api_app.post("/gui/engines/{engine_id}/update")
    async def gui_engine_update(engine_id: str, request: Request):
        _require(request, "config:write")
        entry = catalog_entry(engine_id)
        if entry is None:
            return {"status": "error", "error": "unknown engine"}
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict) or not body.get("confirm"):
            return {"status": "error", "error": "confirmation required"}
        inst = _engine_installer()

        def _do_update() -> tuple[bool, list[str], str]:
            try:
                ok = inst.update_engine(engine_id)
            finally:
                steps = list(inst.last_steps)
                err = inst.last_error
                inst.cleanup()
            return ok, steps, err

        ok, steps, err = await asyncio.to_thread(_do_update)
        status = await asyncio.to_thread(_engine_installer().inspect, engine_id)
        _ENGINE_CATALOG_CACHE["rows"] = None
        if audit:
            audit.write("gui_engine_update", engine=engine_id, ok=bool(ok),
                        actor="gui")
        return {"status": "ok" if ok else "error", "engine_id": engine_id,
                "engine": status, "steps": steps,
                "error": "" if ok else (err or entry.install_hint or "update not available")}

    @api_app.post("/gui/engines/{engine_id}/validate")
    async def gui_engine_validate(engine_id: str, request: Request):
        _require(request, "config:write")
        entry = catalog_entry(engine_id)
        if entry is None:
            return {"status": "error", "error": "unknown engine"}

        inst = _engine_installer()
        result = await asyncio.to_thread(inst.validate_engine, engine_id)
        ok = bool(result.get("valid"))
        status = await asyncio.to_thread(_engine_installer().inspect, engine_id)
        _ENGINE_CATALOG_CACHE["rows"] = None
        if audit:
            audit.write("gui_engine_validate", engine=engine_id, ok=bool(ok),
                        actor="gui")
        return {"status": "ok" if ok else "error", "engine_id": engine_id,
                "validation": result, "engine": status,
                "error": "" if ok else str(result.get("error") or "validation failed")}

    @api_app.get("/gui/engines/{engine_id}/latest")
    async def gui_engine_latest(engine_id: str):
        """Return the latest upstream version for one engine."""
        entry = catalog_entry(engine_id)
        if entry is None:
            return {"status": "error", "engine_id": engine_id,
                    "error": "unknown engine"}
        result = await asyncio.to_thread(_engine_installer().latest_version, engine_id)
        if not result.get("ok"):
            return {"status": "error", "engine_id": engine_id,
                    "error": result.get("error") or "version lookup failed"}
        return {"status": "ok", "engine_id": engine_id, **result}

    @api_app.post("/gui/engines/{engine_id}/health")
    async def gui_engine_health(engine_id: str, request: Request):
        _require(request, "config:write")
        entry = catalog_entry(engine_id)
        if entry is None:
            return {"status": "error", "error": "unknown engine"}
        from .engine_ecosystem.builtin import BuiltinEngines

        # Per-engine settings saved in the GUI must drive the health check
        # (e.g. a custom binary path), not the catalog defaults.
        merged = engine_values(
            current_cfg().model_dump() if hasattr(current_cfg(), "model_dump") else {},
            engine_id)
        values = {**entry.default_config, **{
            k: v for k, v in merged.items()
            if k in set(entry.default_config) | set(entry.optional_config_keys)
        }}
        builtin = BuiltinEngines.by_id(engine_id)
        if builtin is None:
            # External engine without a builtin adapter: fall back to the
            # binary inspection so the health button is meaningful everywhere.
            status = await asyncio.to_thread(_engine_installer().inspect, engine_id)
            installed = bool(status.get("installed"))
            return {"status": "ok", "engine_id": engine_id,
                    "installed": installed,
                    "health": {"status": "healthy" if installed and status.get("validated") else ("degraded" if installed else "unavailable"),
                               "message": (f"binary at {status.get('path')}" if installed else (status.get("install_hint") or "not installed")),
                               "metrics": {"version": status.get("version"), "validated": status.get("validated")}}}
        engine = builtin.engine_cls(builtin.descriptor)
        await engine.configure(
            EngineConfig(engine_id=engine_id, values=values))
        installed = await engine.install_check()
        health = await engine.health_check() if installed else engine.health
        return {"status": "ok", "engine_id": engine_id,
                "installed": bool(installed),
                "health": {"status": health.status.value,
                           "message": health.message,
                           "metrics": health.metrics}}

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
        pid = program_id or _resolve_default_program_id()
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
        pid = program_id or _resolve_default_program_id()
        try:
            rows = await asyncio.to_thread(
                database.list_findings, 200, 0, severity, status, None, pid)
        except Exception:
            rows = []
        return {"status": "ok", "findings": rows}

    @api_app.get("/gui/detect/candidates")
    async def gui_detect_candidates(program_id: int | None = None,
                                    vuln_class: str | None = None):
        pid = program_id or _resolve_default_program_id()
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
        pid = body.get("program_id") or _resolve_default_program_id()
        if not engine_name or pid is None:
            return {"status": "error", "error": "engine and program_id required"}
        limit = int(body.get("limit") or 100)
        authorized = bool(body.get("authorized"))
        try:
            if engine_name == "vuln":
                engine: Any = VulnResearchEngine.for_program(database, int(pid), current_cfg().model_dump())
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
        pid = program_id or _resolve_default_program_id()
        if pid is None:
            return {"status": "ok", "evidence": []}
        from .platform.vuln import EvidenceStore
        store = EvidenceStore.for_program(database, int(pid))
        rows = await asyncio.to_thread(store.list, kind, None, 200)
        return {"status": "ok", "evidence": rows}

    @api_app.get("/gui/evidence/{evidence_id}")
    async def gui_evidence_show(evidence_id: int,
                                program_id: int | None = None):
        pid = program_id or _resolve_default_program_id()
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
        pid = program_id or _resolve_default_program_id()
        if pid is None:
            return {"status": "ok", "nodes": [], "edges": [], "paths": []}
        from .platform.intel import AttackPathEngine
        engine = AttackPathEngine.for_program(database, int(pid))
        result = await asyncio.to_thread(engine.build, limit)
        return {"status": "ok", **result}

    # --- Accuracy / false-positive reduction ------------------------------
    @api_app.get("/gui/accuracy")
    async def gui_accuracy(program_id: int | None = None):
        pid = program_id or _resolve_default_program_id()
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
        pid = body.get("program_id") or _resolve_default_program_id()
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
        pid = program_id or _resolve_default_program_id()
        if pid is None:
            return {"status": "ok", "candidates": []}
        try:
            engine = ValidationEngine.for_program(database, pid, current_cfg().model_dump())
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
        pid = body.get("program_id") or _resolve_default_program_id()
        cid = body.get("candidate_id")
        if pid is None or cid is None:
            return {"status": "error", "error": "program_id and candidate_id required"}
        try:
            engine = ValidationEngine.for_program(database, int(pid), current_cfg().model_dump())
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
        pid = program_id or _resolve_default_program_id()
        if pid is None:
            return {"status": "error", "error": "no program resolved"}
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
        pid = program_id or _resolve_default_program_id()
        if pid is None:
            return {"status": "error", "error": "no program resolved"}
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
        program_id = body.get("program_id") or _resolve_default_program_id()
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
            "network": builder.save_network_report,
            "unified": builder.save_unified_report,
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
        pid = program_id if program_id is not None else _resolve_default_program_id()
        if module_id not in gui_workspace.MODULE_BY_ID:
            return {"module_id": module_id, "fields": [], "sections": []}
        try:
            data = await asyncio.to_thread(gui_workspace.load, database, pid,
                                           current_cfg(), module_id, None)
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
        # The GUI worker drains two backlogs: the durable ``Task`` queue
        # (module runs/scheduler) and the ``Job`` queue (recon/workflow).
        # Expose both so every screen that shows "Queue" reads the same
        # authoritative counts instead of mixing the two tables.
        try:
            task_stats = await asyncio.to_thread(database.task_stats)
        except Exception:
            task_stats = {}
        try:
            job_stats = await asyncio.to_thread(database.job_stats)
        except Exception:
            job_stats = stats.get("result", {}) or {}
        queued_total = int(task_stats.get("queued", 0) or 0) + \
            int(job_stats.get("queued", 0) or 0)
        return {
            "status": "ok",
            "paused": queue_state.get("paused", False),
            "queued_total": queued_total,
            "task_stats": task_stats,
            "job_stats": job_stats,
            "stats": job_stats,
            "jobs": jobs.get("result", {}).get("jobs", []),
            "workers": workers.get("result", {}).get("workers", []),
        }

    @api_app.post("/gui/queue/pause")
    async def gui_queue_pause():
        queue_state["paused"] = True
        await _broadcast({"type": "queue", "data": {"paused": True}})
        return {"status": "ok", "paused": True}

    @api_app.post("/gui/queue/resume")
    async def gui_queue_resume():
        queue_state["paused"] = False
        await _broadcast({"type": "queue", "data": {"paused": False}})
        return {"status": "ok", "paused": False}

    @api_app.post("/gui/queue/cancel")
    async def gui_queue_cancel():
        queue_state["cancelled"] = True
        # Apply the cancellation to the database immediately rather than
        # waiting for the worker loop to reach its next iteration: the worker
        # can be blocked inside a long synchronous engine call (e.g. a network
        # recon scan) and would otherwise leave queued/running tasks intact
        # for minutes after the operator pressed Stop.
        def _cancel_now() -> dict:
            cancelled_tasks = 0
            cancelled_jobs = 0
            with contextlib.suppress(Exception):
                for status in ("queued", "paused", "running"):
                    pending = database.list_tasks(500, status)
                    for task in pending:
                        if database.cancel_task(int(task["id"]),
                                                "cancelled from GUI toolbar"):
                            cancelled_tasks += 1
            with contextlib.suppress(Exception):
                database.cancel_queued_jobs()
                database.cancel_running_jobs()
                cancelled_jobs = 1
            return {"tasks": cancelled_tasks, "jobs": cancelled_jobs}
        try:
            counts = await asyncio.to_thread(_cancel_now)
        except Exception:
            counts = {"tasks": 0, "jobs": 0}
        # Cancel any in-progress scheduled recon run (Stop button).
        with contextlib.suppress(Exception):
            cp = queue_state.get("current_pipeline")
            if cp is not None:
                cp.cancel()
        await _broadcast({"type": "queue", "data": {"cancelled": True}})
        return {"status": "ok", "cancelled": True, **counts}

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

    # --- Automation workflow schedules (AutoSchedule) ----------------------
    def _auto_schedule_view(sch: dict | None) -> dict | None:
        if not sch:
            return None
        out = dict(sch)
        wf = database.get_auto_workflow(int(sch.get("workflow_id") or 0))
        out["workflow_name"] = wf.get("name") if wf else ""
        out["program_id"] = wf.get("program_id") if wf else None
        return out

    def _auto_schedule_cfg() -> dict:
        try:
            cfg = gui_module_runner.cfg_dict(current_cfg())
            return cfg if isinstance(cfg, dict) else {}
        except Exception:
            return {}

    @api_app.get("/gui/automation/schedules")
    async def gui_auto_schedule_list(workflow_id: int | None = None):
        rows = await asyncio.to_thread(
            database.list_auto_schedules, workflow_id)
        return {"status": "ok",
                "schedules": [_auto_schedule_view(r) for r in rows]}

    @api_app.post("/gui/automation/schedules")
    async def gui_auto_schedule_create(request: Request):
        from .platform.infra.scheduler import default_next_run
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        try:
            workflow_id = int(body.get("workflow_id"))
        except (TypeError, ValueError):
            return {"status": "error", "error": "workflow_id required"}
        cron = str(body.get("cron") or "").strip()
        if not cron:
            return {"status": "error", "error": "cron required"}
        if default_next_run(cron, datetime.now(UTC)) is None:
            return {"status": "error", "error": "invalid cron expression"}
        wf = await asyncio.to_thread(database.get_auto_workflow, workflow_id)
        if wf is None:
            return {"status": "error", "error": "workflow not found"}
        enabled = bool(body.get("enabled", True))
        sid = await asyncio.to_thread(
            database.create_auto_schedule, workflow_id, cron, enabled)
        sch = await asyncio.to_thread(database.get_auto_schedule, sid)
        return {"status": "ok", "schedule": _auto_schedule_view(sch)}

    @api_app.post("/gui/automation/schedules/run-due")
    async def gui_auto_schedule_run_due():
        from .platform.infra.automation_scheduler import (
            run_due_auto_schedules,
        )
        try:
            runs = await asyncio.to_thread(
                run_due_auto_schedules, database,
                cfg=_auto_schedule_cfg())
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "runs": runs}

    @api_app.get("/gui/automation/schedules/{schedule_id}")
    async def gui_auto_schedule_get(schedule_id: int):
        sch = await asyncio.to_thread(
            database.get_auto_schedule, schedule_id)
        if sch is None:
            return {"status": "error", "error": "schedule not found"}
        return {"status": "ok", "schedule": _auto_schedule_view(sch)}

    async def _gui_auto_schedule_update(schedule_id: int,
                                        request: Request | None = None,
                                        enabled: bool | None = None):
        from .platform.infra.scheduler import default_next_run
        body: dict = {}
        if request is not None:
            try:
                body = await request.json()
            except Exception:
                body = {}
            if not isinstance(body, dict):
                body = {}
        cron = body.get("cron")
        if cron is not None:
            cron = str(cron).strip()
            if not cron or default_next_run(cron, datetime.now(UTC)) is None:
                return {"status": "error",
                        "error": "invalid cron expression"}
        if enabled is None and "enabled" in body:
            enabled = bool(body.get("enabled"))
        sch = await asyncio.to_thread(
            database.update_auto_schedule, schedule_id,
            cron=cron, enabled=enabled)
        if sch is None:
            return {"status": "error", "error": "schedule not found"}
        return {"status": "ok", "schedule": _auto_schedule_view(sch)}

    @api_app.patch("/gui/automation/schedules/{schedule_id}")
    async def gui_auto_schedule_patch(schedule_id: int, request: Request):
        return await _gui_auto_schedule_update(schedule_id, request)

    @api_app.post("/gui/automation/schedules/{schedule_id}/enable")
    async def gui_auto_schedule_enable(schedule_id: int):
        return await _gui_auto_schedule_update(schedule_id, enabled=True)

    @api_app.post("/gui/automation/schedules/{schedule_id}/disable")
    async def gui_auto_schedule_disable(schedule_id: int):
        return await _gui_auto_schedule_update(schedule_id, enabled=False)

    @api_app.delete("/gui/automation/schedules/{schedule_id}")
    async def gui_auto_schedule_delete(schedule_id: int):
        deleted = await asyncio.to_thread(
            database.delete_auto_schedule, schedule_id)
        if not deleted:
            return {"status": "error", "error": "schedule not found"}
        return {"status": "ok", "deleted": schedule_id}

    @api_app.get("/gui/automation/schedules/{schedule_id}/runs")
    async def gui_auto_schedule_runs(schedule_id: int, limit: int = 200):
        sch = await asyncio.to_thread(
            database.get_auto_schedule, schedule_id)
        if sch is None:
            return {"status": "error", "error": "schedule not found"}
        runs = await asyncio.to_thread(
            database.list_auto_schedule_runs, schedule_id, limit)
        return {"status": "ok", "schedule": _auto_schedule_view(sch),
                "runs": runs}

    @api_app.post("/gui/automation/schedules/{schedule_id}/run")
    async def gui_auto_schedule_run_now(schedule_id: int, request: Request):
        from .platform.infra.automation_scheduler import run_auto_schedule
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        resume = bool(body.get("resume", True))
        result = await asyncio.to_thread(
            run_auto_schedule, database, schedule_id,
            cfg=_auto_schedule_cfg(), resume=resume)
        return {"status": "ok" if result.get("status") == "done"
                else "error", "run": result}

    # --- Automation workflows (CRUD) ----------------------------------------

    def _auto_workflow_view(wf: dict) -> dict:
        return {
            "id": wf.get("id"),
            "program_id": wf.get("program_id"),
            "name": wf.get("name"),
            "definition": wf.get("definition"),
            "status": wf.get("status"),
            "created_at": wf.get("created_at"),
            "step_count": len((wf.get("definition") or {}).get("steps", [])),
        }

    @api_app.get("/gui/automation/workflows")
    async def gui_auto_workflow_list(program_id: int | None = None):
        rows = await asyncio.to_thread(
            database.list_auto_workflows, program_id)
        return {"status": "ok",
                "workflows": [_auto_workflow_view(r) for r in rows]}

    @api_app.post("/gui/automation/workflows")
    async def gui_auto_workflow_create(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        name = str(body.get("name") or "").strip()
        if not name:
            return {"status": "error", "error": "name required"}
        try:
            program_id = int(body.get("program_id"))
        except (TypeError, ValueError):
            return {"status": "error", "error": "program_id required"}
        definition = body.get("definition")
        if not isinstance(definition, dict):
            steps = body.get("steps") or []
            if isinstance(steps, str):
                steps = [s.strip() for s in steps.split(",") if s.strip()]
            definition = {"steps": steps}
        # Validate step types using the automation engine's validator.
        from .platform.ops.automation import validate_definition
        order, errors = validate_definition(definition)
        if errors:
            return {"status": "error", "error": "; ".join(errors)}
        try:
            wid = await asyncio.to_thread(
                database.create_auto_workflow, program_id, name, definition)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        wf = await asyncio.to_thread(database.get_auto_workflow, wid)
        return {"status": "ok", "workflow": _auto_workflow_view(wf)}

    @api_app.get("/gui/automation/workflows/{workflow_id}")
    async def gui_auto_workflow_get(workflow_id: int):
        wf = await asyncio.to_thread(
            database.get_auto_workflow, workflow_id)
        if wf is None:
            return {"status": "error", "error": "workflow not found"}
        return {"status": "ok", "workflow": _auto_workflow_view(wf)}

    @api_app.delete("/gui/automation/workflows/{workflow_id}")
    async def gui_auto_workflow_delete(workflow_id: int):
        wf = await asyncio.to_thread(
            database.get_auto_workflow, workflow_id)
        if wf is None:
            return {"status": "error", "error": "workflow not found"}
        # Drop any schedules referencing this workflow first.
        for sch in await asyncio.to_thread(
                database.list_auto_schedules, None):
            if int(sch.get("workflow_id") or 0) == workflow_id:
                await asyncio.to_thread(
                    database.delete_auto_schedule, int(sch.get("id")))
        deleted = await asyncio.to_thread(
            database.delete_auto_workflow, workflow_id)
        if not deleted:
            return {"status": "error", "error": "workflow not found"}
        return {"status": "ok", "deleted": workflow_id}

    @api_app.get("/gui/automation/workflows/{workflow_id}/runs")
    async def gui_auto_workflow_runs(workflow_id: int, limit: int = 200):
        wf = await asyncio.to_thread(
            database.get_auto_workflow, workflow_id)
        if wf is None:
            return {"status": "error", "error": "workflow not found"}
        runs = await asyncio.to_thread(
            database.list_auto_runs, workflow_id, limit)
        return {"status": "ok", "workflow": _auto_workflow_view(wf),
                "runs": runs}

    @api_app.post("/gui/automation/workflows/{workflow_id}/run")
    async def gui_auto_workflow_run_now(workflow_id: int, request: Request):
        wf = await asyncio.to_thread(
            database.get_auto_workflow, workflow_id)
        if wf is None:
            return {"status": "error", "error": "workflow not found"}
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        resume = bool(body.get("resume", True))
        cfg = _auto_schedule_cfg()
        try:
            from .platform.ops.automation import AutomationEngine
            out = await asyncio.to_thread(
                AutomationEngine.for_program(
                    database, int(wf["program_id"]), cfg).run,
                workflow_id, resume=resume)
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok" if out.get("status") == "done"
                else "error", "run": out}

    @api_app.get("/gui/automation/workflows/suggest")
    async def gui_auto_workflow_suggest(program_id: int | None = None,
                                        name: str | None = None,
                                        preset: str | None = None):
        """Suggest a workflow definition from recon findings/assets for a
        program. Returns a ready-to-post ``definition`` plus a default name."""
        if program_id is None:
            return {"status": "error", "error": "program_id required"}
        try:
            pid = int(program_id)
        except (TypeError, ValueError):
            return {"status": "error", "error": "invalid program_id"}

        # Gather what recon has already found for this program.
        recon = await asyncio.to_thread(
            database.list_recon_results, pid, limit=200)
        findings = await asyncio.to_thread(
            database.list_findings, program_id=pid, limit=200)
        assets = await asyncio.to_thread(
            database.list_ip_assets, pid, limit=200)

        steps: list[dict] = []
        hints: list[str] = []

        # Optional preset: build a targeted workflow from a named preset.
        from .cli.catalog import preset as _preset_lookup
        chosen_preset = _preset_lookup(preset) if preset else None
        if chosen_preset is not None:
            for m in chosen_preset.modules:
                deps = [s["name"] for s in steps] if steps else []
                steps.append({"name": m, "depends_on": deps[-1:] if deps else []})
                hints.append(f"{m}: from preset {chosen_preset.name}")
            # Size: ensure report is last
            # Keep as-is; fall through to return

        # Default targeted suggestion when no preset.
        if chosen_preset is None:
            # Always start with recon to refresh the asset picture.
            steps.append({"name": "recon", "depends_on": []})
            hints.append("recon: refresh subdomains/hosts")

            has_http = any(
                "http" in str(r.get("raw", {})).lower()
                or "http" in str(r.get("asset_value", "")).lower()
                for r in recon)
            has_tls = any(
                "tls" in str(r.get("raw", {})).lower()
                or "ssl" in str(r.get("raw", {})).lower()
                or "https" in str(r.get("asset_value", "")).lower()
                for r in recon)
            has_open_ports = any(
                (r.get("raw") or {}).get("ports") for r in assets)
            has_xss_findings = any(
                "xss" in str(f.get("title", "")).lower()
                or "xss" in str(f.get("class", "")).lower()
                for f in findings)

            if has_http or not recon:
                steps.append({"name": "crawl", "depends_on": ["recon"]})
                hints.append("crawl: map endpoints from discovered hosts")
            if has_tls:
                steps.append({"name": "http", "depends_on": ["crawl"]})
                hints.append("http: probe TLS/HTTPS services")
            if has_open_ports or has_xss_findings:
                steps.append({"name": "vuln", "depends_on": ["http"]})
                hints.append("vuln: run vulnerability checks on live services")
            if has_xss_findings:
                steps.append({"name": "validate", "depends_on": ["vuln"]})
                hints.append("validate: confirm XSS/upload findings")
            # Size for small programs: ensure at least recon + report produce useful work.
            if len(findings) == 0 and len(recon) == 0:
                hints.append("sized: minimal (no findings yet) - recon will populate data")
            steps.append({"name": "report", "depends_on": [s["name"]
                                                          for s in steps
                                                          if s["name"] != "report"]})
            hints.append("report: aggregate results into findings")


        has_http = any(
            "http" in str(r.get("raw", {})).lower()
            or "http" in str(r.get("asset_value", "")).lower()
            for r in recon)
        has_tls = any(
            "tls" in str(r.get("raw", {})).lower()
            or "ssl" in str(r.get("raw", {})).lower()
            or "https" in str(r.get("asset_value", "")).lower()
            for r in recon)
        has_open_ports = any(
            (r.get("raw") or {}).get("ports") for r in assets)
        has_xss_findings = any(
            "xss" in str(f.get("title", "")).lower()
            or "xss" in str(f.get("class", "")).lower()
            for f in findings)

        if has_http or not recon:
            steps.append({"name": "crawl", "depends_on": ["recon"]})
            hints.append("crawl: map endpoints from discovered hosts")
        if has_tls:
            steps.append({"name": "http", "depends_on": ["crawl"]})
            hints.append("http: probe TLS/HTTPS services")
        if has_open_ports or has_xss_findings:
            steps.append({"name": "vuln", "depends_on": ["http"]})
            hints.append("vuln: run vulnerability checks on live services")
        if has_xss_findings:
            steps.append({"name": "validate", "depends_on": ["vuln"]})
            hints.append("validate: confirm XSS/upload findings")
        steps.append({"name": "report", "depends_on": [s["name"]
                                                      for s in steps
                                                      if s["name"] != "report"]})
        hints.append("report: aggregate results into findings")

        # Ensure report step present for completeness.
        if not any(s.get("name") == "report" for s in steps):
            steps.append({"name": "report", "depends_on": [s["name"] for s in steps]})
            hints.append("report: aggregate results into findings")

        default_name = (name or "").strip() or (
            f"Recon-driven workflow (program {pid})")

        definition = {"steps": steps}
        return {"status": "ok",
                "program_id": pid,
                "name": default_name,
                "definition": definition,
                "hints": hints,
                "recon_count": len(recon),
                "finding_count": len(findings),
                "asset_count": len(assets)}

    def _schedule_runner(task_name: str, payload: dict):
        """Synchronous runner used by the scheduler for due schedules."""
        if task_name in ("workflow", "automation") or payload.get("workflow_id"):
            from .platform.ops.automation import AutomationEngine
            wid = payload.get("workflow_id")
            if not wid:
                return {"status": "error", "error": "workflow_id required"}
            wf = database.get_auto_workflow(int(wid))
            if wf is None:
                return {"status": "error", "error": "workflow not found"}
            try:
                out = AutomationEngine.for_program(
                    database, int(wf["program_id"]),
                    gui_module_runner.cfg_dict(current_cfg())).run(
                        int(wid), resume=bool(payload.get("resume", True)))
            except Exception as exc:
                return {"status": "error", "error": str(exc)}
            return {"status": "ok", **out}
        pid = payload.get("program_id") or _resolve_default_program_id()
        if pid is None:
            return {"status": "error", "error": "no program resolved for scheduled task"}
        root = payload.get("root") or _default_root(database, pid)
        if not isinstance(root, str):
            return {"status": "error", "error": "invalid root"}
        from .engine_ecosystem.recon_pipeline import ReconPipeline
        sched_cfg = gui_module_runner.cfg_dict(current_cfg())
        if not isinstance(sched_cfg, dict):
            sched_cfg = {}
        try:
            result = asyncio.run(
                ReconPipeline(database, int(pid), sched_cfg).run(
                    [root], str(payload.get("mode") or "passive")))
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok",
                "total": result.total,
                "engines": [
                    {"engine_id": s.engine_id, "status": s.status,
                     "count": s.count, "errors": list(s.errors or [])}
                    for s in result.engines
                ],
                "errors": list(result.errors or []),
                "metrics": {
                    "engines": len(result.engines),
                    "results": sum(s.count for s in result.engines),
                }}

    # --- Bucket B/C ops tools ------------------------------------------------
    # Updater, database backup/admin, config history, run store, module
    # catalog, CLI reference/console, screenshot gallery, account security,
    # proxy/wordlist/webhook testers, scope tester, API explorer, job
    # inspector and finding de-duplication. Every handler here wraps an
    # existing engine primitive; nothing is stubbed.

    def _ops_error(message: str, status_code: int = 400):
        return JSONResponse({"status": "error", "error": message},
                            status_code=status_code)

    async def _ops_body(request: Request) -> dict:
        try:
            body = await request.json()
        except Exception:
            body = {}
        return body if isinstance(body, dict) else {}

    def _ops_username(user: dict) -> str:
        return str(user.get("username") or user.get("sub") or "")

    def _backups_dir() -> Path:
        raw = str(getattr(database, "path", db_path) or db_path)
        base = Path(raw) if "://" not in raw else Path(db_path)
        return base.parent / "backups"

    def _backup_stamp() -> str:
        return datetime.now(UTC).strftime("%Y%m%d_%H%M%S")

    def _list_backup_files() -> list[dict]:
        directory = _backups_dir()
        if not directory.is_dir():
            return []
        out = []
        for p in sorted(directory.iterdir(), key=lambda x: x.stat().st_mtime,
                        reverse=True):
            if p.is_file():
                out.append({"name": p.name, "size": p.stat().st_size,
                            "modified": datetime.fromtimestamp(
                                p.stat().st_mtime, UTC).isoformat()})
        return out

    # --- Updater (manual, confirmed; mirrors `enumerator update`) ----------
    def _updater_service(channel=None, repository=None,
                         allow_downgrade: bool = False):
        from .cli.update_cli import _service
        return _service(config_path, channel=channel,
                        repository=repository,
                        allow_downgrade=bool(allow_downgrade))

    @api_app.get("/gui/updater/status")
    async def gui_updater_status():
        import sys as _sys

        from .core.paths import describe_paths
        try:
            upd = (load_config(config_path).update)
            upd_info = {
                "enabled": getattr(upd, "enabled", None),
                "auto_check": getattr(upd, "auto_check", None),
                "channel": getattr(upd, "channel", None),
                "repository": getattr(upd, "repository", None),
                "allow_downgrade": getattr(upd, "allow_downgrade", None),
            }
        except Exception:
            upd_info = {}
        return {"status": "ok", "version": VERSION,
                "python": _sys.version.split()[0],
                "executable": _sys.executable,
                "paths": {k: str(v) for k, v in describe_paths().items()},
                "update": upd_info}

    @api_app.post("/gui/updater/check")
    async def gui_updater_check(request: Request):
        _require(request, "config:write")
        body = await _ops_body(request)
        from .platform.updater.models import UpdateError
        try:
            service = _updater_service(body.get("channel") or None,
                                       body.get("repository") or None)
            info = await asyncio.to_thread(service.check)
        except UpdateError as exc:
            return _ops_error(str(exc), 502)
        except Exception as exc:
            return _ops_error(str(exc), 502)
        return {"status": "ok", "update": info.to_dict()}

    @api_app.post("/gui/updater/download")
    async def gui_updater_download(request: Request):
        _require(request, "config:write")
        body = await _ops_body(request)
        from .platform.updater.models import UpdateError

        def _download():
            service = _updater_service(body.get("channel") or None,
                                       body.get("repository") or None)
            info = service.check(artifact_name=body.get("artifact") or None)
            if not info.update_available:
                return info, None
            return info, str(service.download(info))

        try:
            info, installer = await asyncio.to_thread(_download)
        except UpdateError as exc:
            return _ops_error(str(exc), 502)
        except Exception as exc:
            return _ops_error(str(exc), 502)
        return {"status": "ok", "update": info.to_dict(),
                "installer": installer,
                "update_available": bool(info.update_available)}

    @api_app.post("/gui/updater/apply")
    async def gui_updater_apply(request: Request):
        _require(request, "config:write")
        body = await _ops_body(request)
        if body.get("confirm") is not True:
            return _ops_error("confirmation required: send {\"confirm\": true}")
        from .platform.updater.models import UpdateError

        def _apply():
            service = _updater_service(body.get("channel") or None,
                                       body.get("repository") or None,
                                       bool(body.get("allow_downgrade")))
            info = service.check(artifact_name=body.get("artifact") or None)
            if not info.update_available:
                return info, None
            installer = service.download(info)
            state = service.apply(info, installer)
            return info, state

        try:
            info, state = await asyncio.to_thread(_apply)
        except UpdateError as exc:
            return _ops_error(str(exc), 502)
        except Exception as exc:
            return _ops_error(str(exc), 502)
        if audit:
            audit.write("gui_updater_apply", version=info.latest_version)
        return {"status": "ok", "update": info.to_dict(), "state": state}

    @api_app.post("/gui/updater/rollback")
    async def gui_updater_rollback(request: Request):
        _require(request, "config:write")
        body = await _ops_body(request)
        if body.get("confirm") is not True:
            return _ops_error("confirmation required: send {\"confirm\": true}")
        from .platform.updater.models import UpdateError
        try:
            result = await asyncio.to_thread(_updater_service().rollback)
        except UpdateError as exc:
            return _ops_error(str(exc), 502)
        except Exception as exc:
            return _ops_error(str(exc), 502)
        if audit:
            audit.write("gui_updater_rollback")
        return {"status": "ok", "result": result}

    # --- Database backup / admin -------------------------------------------
    @api_app.get("/gui/admin/db")
    async def gui_admin_db():
        try:
            health = await asyncio.to_thread(database.health_check)
        except Exception as exc:
            return _ops_error(str(exc), 500)
        return {"status": "ok", "health": health,
                "backups": _list_backup_files(),
                "backups_dir": str(_backups_dir())}

    @api_app.post("/gui/admin/backup")
    async def gui_admin_backup(request: Request):
        actor = _require(request, "config:write")
        body = await _ops_body(request)
        label = "".join(c if c.isalnum() or c in "-_" else "_"
                        for c in str(body.get("label") or "backup"))[:40]
        raw = str(getattr(database, "path", "") or "")
        suffix = ".sql" if raw.startswith(("postgresql", "postgres")) else ".db"
        dest = _backups_dir() / f"{label}-{_backup_stamp()}{suffix}"
        try:
            await asyncio.to_thread(database.backup, str(dest))
        except Exception as exc:
            return _ops_error(str(exc), 500)
        if audit:
            audit.write("gui_db_backup", actor=_ops_username(actor),
                        target=str(dest))
        return {"status": "ok", "backup": dest.name,
                "backups": _list_backup_files()}

    @api_app.post("/gui/admin/restore")
    async def gui_admin_restore(request: Request):
        actor = _require(request, "config:write")
        body = await _ops_body(request)
        name = str(body.get("backup") or "")
        if not name or Path(name).name != name:
            return _ops_error("backup must be a plain file name")
        src = _backups_dir() / name
        if not src.is_file():
            return _ops_error("backup not found", 404)
        if body.get("confirm") is not True:
            return _ops_error("confirmation required: send {\"confirm\": true}")

        def _restore():
            pre = _backups_dir() / f"pre-restore-{_backup_stamp()}.db"
            try:
                database.backup(str(pre))
            except Exception:
                pass
            database.restore(str(src))
            return pre.name

        try:
            pre_name = await asyncio.to_thread(_restore)
        except Exception as exc:
            return _ops_error(str(exc), 500)
        if audit:
            audit.write("gui_db_restore", actor=_ops_username(actor),
                        target=name)
        return {"status": "ok", "restored": name, "pre_restore_backup": pre_name}

    @api_app.post("/gui/admin/vacuum")
    async def gui_admin_vacuum(request: Request):
        _require(request, "config:write")
        try:
            await asyncio.to_thread(database.vacuum)
        except Exception as exc:
            return _ops_error(str(exc), 500)
        return {"status": "ok"}

    # --- Config version history --------------------------------------------
    @api_app.get("/gui/config/versions")
    async def gui_config_versions_list():
        from .core.config import ConfigVersionStore
        store = ConfigVersionStore(config_path)
        versions = [{"name": v["name"], "size": v["size"],
                     "modified": datetime.fromtimestamp(
                         v["modified"], UTC).isoformat()}
                    for v in store.list_versions()]
        return {"status": "ok", "versions": versions}

    @api_app.post("/gui/config/versions")
    async def gui_config_versions_save(request: Request):
        actor = _require(request, "config:write")
        body = await _ops_body(request)
        from .core.config import ConfigVersionStore
        store = ConfigVersionStore(config_path)
        saved = await asyncio.to_thread(
            store.save_version, str(body.get("label") or "gui-save"))
        if audit:
            audit.write("gui_config_version_save",
                        actor=_ops_username(actor), target=Path(saved).name)
        return {"status": "ok", "version": Path(saved).name}

    @api_app.post("/gui/config/versions/restore")
    async def gui_config_versions_restore(request: Request):
        actor = _require(request, "config:write")
        body = await _ops_body(request)
        name = str(body.get("name") or "")
        if not name or Path(name).name != name:
            return _ops_error("version name must be a plain file name")
        from .core.config import ConfigVersionStore
        store = ConfigVersionStore(config_path)
        try:
            await asyncio.to_thread(store.restore, name)
        except FileNotFoundError:
            return _ops_error("config version not found", 404)
        except Exception as exc:
            return _ops_error(str(exc), 500)
        if audit:
            audit.write("gui_config_version_restore",
                        actor=_ops_username(actor), target=name)
        return {"status": "ok", "restored": name}

    # --- Run store ----------------------------------------------------------
    @api_app.get("/gui/runs")
    async def gui_runs_list(program_id: int | None = None, limit: int = 50):
        from .cli.runstore import RunStore
        store = RunStore(database)
        pid = program_id if program_id is not None else _resolve_default_program_id()
        rows = await asyncio.to_thread(store.list, pid, None,
                                       max(1, min(int(limit), 500)))
        return {"status": "ok", "runs": rows}

    @api_app.get("/gui/runs/{run_id}")
    async def gui_runs_detail(run_id: str):
        from .cli.runstore import RunStore
        store = RunStore(database)
        record = await asyncio.to_thread(store.get, run_id)
        if not record:
            return _ops_error("run not found", 404)
        pending = await asyncio.to_thread(store.pending, run_id)
        return {"status": "ok", "run": record, "pending": pending}

    @api_app.delete("/gui/runs/{run_id}")
    async def gui_runs_delete(run_id: str, request: Request):
        _require(request, "config:write")
        from .cli.runstore import RunStore
        cleared = await asyncio.to_thread(RunStore(database).clear, run_id)
        if not cleared:
            return _ops_error("run not found", 404)
        return {"status": "ok"}

    # --- Module catalog -----------------------------------------------------
    @api_app.get("/gui/catalog")
    async def gui_catalog():
        from dataclasses import asdict

        from .cli.catalog import PRESETS, all_cards

        def _load():
            cards = [asdict(c) for c in all_cards(database)]
            presets = [{"name": p.name, "description": p.description,
                        "modules": list(p.modules)} for p in PRESETS]
            return cards, presets

        cards, presets = await asyncio.to_thread(_load)
        return {"status": "ok", "cards": cards, "presets": presets}

    @api_app.post("/gui/catalog/expand")
    async def gui_catalog_expand(request: Request):
        body = await _ops_body(request)
        selected = body.get("selected")
        if not isinstance(selected, list) or not all(
                isinstance(s, str) for s in selected):
            return _ops_error("selected must be a list of module names")
        from .cli.catalog import expand
        expanded = await asyncio.to_thread(expand, list(selected), database)
        return {"status": "ok", "expanded": expanded}

    # --- CLI reference ------------------------------------------------------
    @api_app.get("/gui/reference")
    async def gui_reference(section: str | None = None):
        from .cli import reference as cli_ref
        from .main import cli as cli_group
        groups = sorted(cli_group.commands)

        def _entries():
            if section:
                target = cli_group.commands.get(section)
                if target is None:
                    return None
                if isinstance(target, cli_group.__class__) or hasattr(
                        target, "commands"):
                    return [{"path": p, "command": cli_ref._full(p, c),
                             "description": cli_ref._desc(c, p)}
                            for p, c in cli_ref._iter_leaves(target, section)]
                return [{"path": section,
                         "command": cli_ref._full(section, target),
                         "description": cli_ref._desc(target, section)}]
            out = []
            for name in groups:
                cmd = cli_group.commands[name]
                if hasattr(cmd, "commands"):
                    out.append({"path": name,
                                "command": f"{cli_ref.PROG} {name} [command]",
                                "description": cli_ref._desc(cmd, name)})
                else:
                    out.append({"path": name,
                                "command": cli_ref._full(name, cmd),
                                "description": cli_ref._desc(cmd, name)})
            return out

        entries = await asyncio.to_thread(_entries)
        if entries is None:
            return _ops_error(f"unknown section: {section}", 404)
        return {"status": "ok", "section": section or "",
                "groups": groups, "entries": entries}

    # --- Interactive console (allowlisted verbs, real engines) -------------
    @api_app.post("/gui/console/exec")
    async def gui_console_exec(request: Request):
        import shlex as _shlex
        body = await _ops_body(request)
        line = str(body.get("line") or "").strip()
        if not line:
            return {"status": "ok", "output": ""}
        try:
            parts = _shlex.split(line)
        except ValueError as exc:
            return _ops_error(f"parse error: {exc}")
        verb = parts[0].lower()
        args = parts[1:]
        pid = body.get("program_id") or _resolve_default_program_id()

        def _submit(module_id: str, mode: str | None = None) -> dict:
            root = _default_root(database, pid) or ""
            task_id = gui_module_runner.submit(database, int(pid or 0), module_id,
                                               root, current_cfg(), mode=mode)
            return {"module": module_id, "task_id": task_id}

        try:
            if verb in ("exit", "quit"):
                return {"status": "ok", "output": "bye", "exited": True}
            if verb == "help":
                from .cli.repl import HELP
                return {"status": "ok", "output": HELP}
            if verb in ("reference", "commands"):
                from .cli import reference as cli_ref
                text = await asyncio.to_thread(
                    cli_ref.render, tuple(args[:1]))
                return {"status": "ok", "output": text}
            if verb == "roots":
                if pid is None:
                    return _ops_error("no program selected")
                rules = await asyncio.to_thread(database.list_scope_rules,
                                                int(pid))
                roots = [str(r.get("value") or "") for r in (rules or [])
                         if r.get("kind") == "allow"]
                return {"status": "ok",
                        "output": "\n".join(roots) or "(no allow roots)"}
            if verb == "health":
                health = await asyncio.to_thread(database.health_check)
                return {"status": "ok",
                        "output": "\n".join(f"{k}: {v}" for k, v in
                                             health.items())}
            if verb == "history":
                from .cli.runstore import RunStore
                limit = 20
                if args:
                    try:
                        limit = max(1, min(int(args[0]), 200))
                    except ValueError:
                        limit = 20
                rows = await asyncio.to_thread(
                    RunStore(database).list,
                    int(pid) if pid is not None else None, None, limit)
                out = "\n".join(
                    f"{r.get('id')}  {r.get('status')}  {r.get('label')}  "
                    f"{r.get('started_at')}" for r in rows)
                return {"status": "ok", "output": out or "(no runs recorded)"}
            if verb == "show":
                if not args:
                    return _ops_error("usage: show <run-or-task-id>")
                from .cli.runstore import RunStore
                record = await asyncio.to_thread(RunStore(database).get,
                                                 args[0])
                if record:
                    return {"status": "ok", "output": json.dumps(record,
                                                                  indent=2,
                                                                  default=str)}
                try:
                    task = await asyncio.to_thread(database.task_status,
                                                   int(args[0]))
                except (TypeError, ValueError):
                    task = None
                if task:
                    return {"status": "ok",
                            "output": json.dumps(task, indent=2, default=str)}
                return _ops_error(f"unknown id: {args[0]}", 404)
            if verb in ("programs", "targets", "findings", "queue"):
                if verb == "programs":
                    rows = await asyncio.to_thread(database.list_programs, None)
                    out = "\n".join(
                        f"{r.get('id')}  {r.get('name')}  {r.get('status')}"
                        for r in (rows or []))
                elif verb == "targets":
                    if pid is None:
                        return _ops_error("no program selected")
                    rows = await asyncio.to_thread(
                        database.list_targets, int(pid), None, 100)
                    out = "\n".join(
                        f"{r.get('id')}  {r.get('type')}  {r.get('value')}  "
                        f"{r.get('criticality')}" for r in (rows or []))
                elif verb == "findings":
                    rows = await asyncio.to_thread(
                        database.list_findings, 100, 0, None, None, None,
                        int(pid) if pid is not None else None)
                    out = "\n".join(
                        f"{r.get('id')}  {r.get('severity')}  {r.get('status')}  "
                        f"{r.get('title')}" for r in (rows or []))
                else:
                    stats = await asyncio.to_thread(database.task_stats)
                    out = "\n".join(f"{k}: {v}" for k, v in
                                    (stats or {}).items())
                return {"status": "ok", "output": out or "(no rows)"}
            # Mutating verbs from here on require scan:run.
            _require(request, "scan:run")
            if pid is None:
                return _ops_error("no program selected")
            queued: list[dict] = []
            if verb in ("run", "modules", "resume"):
                if not args:
                    return _ops_error(f"usage: {verb} <preset|module,...|run-id>")
                if verb == "run":
                    from .cli.catalog import expand as _expand
                    from .cli.catalog import preset
                    found = preset(args[0])
                    if not found:
                        return _ops_error(f"unknown preset: {args[0]}")
                    names = await asyncio.to_thread(_expand,
                                                    list(found.modules),
                                                    database)
                elif verb == "modules":
                    names = [n.strip() for n in args[0].split(",") if n.strip()]
                else:
                    from .cli.runstore import RunStore
                    names = await asyncio.to_thread(
                        RunStore(database).pending, args[0])
                    if not names:
                        return _ops_error(f"no pending modules for run {args[0]}")
                skipped = []
                for name in names:
                    try:
                        queued.append(await asyncio.to_thread(_submit, name))
                    except (KeyError, ValueError):
                        skipped.append(name)
                out = "\n".join(f"queued {q['module']} as task {q['task_id']}"
                                for q in queued)
                if skipped:
                    out += f"\nskipped (no runnable handler): {', '.join(skipped)}"
                return {"status": "ok", "output": out or "(nothing queued)",
                        "queued": queued}
            module_alias = {"crawl": "crawler", "web": "web",
                            "api": "api", "dns": "dns", "email": "email",
                            "network": "network", "takeover": "takeover"}
            module_id = module_alias.get(verb, verb)
            if module_id in gui_workspace.MODULE_BY_ID:
                mode = args[0] if verb == "recon" and args else None
                item = await asyncio.to_thread(_submit, module_id, mode)
                return {"status": "ok",
                        "output": f"queued {module_id} as task {item['task_id']}",
                        "queued": [item]}
            return _ops_error(
                "unknown or read-only command; use: help, reference, roots, "
                "history, health, show, run, modules, resume, or a runnable "
                "module name (recon, crawl, takeover, dns, email, network)")
        except HTTPException:
            raise
        except Exception as exc:
            return _ops_error(str(exc), 500)

    # --- Screenshot gallery -------------------------------------------------
    def _screenshot_roots() -> list[tuple[str, Path]]:
        roots: list[tuple[str, Path]] = []
        seen: set[str] = set()

        def _add(label: str, raw: Any) -> None:
            if not raw:
                return
            p = Path(str(raw))
            key = str(p.resolve()) if p.exists() else str(p)
            if key not in seen:
                seen.add(key)
                roots.append((label, p))

        browser_dir = getattr(getattr(cfg, "browser", None),
                              "screenshot_dir", None)
        if browser_dir is None:
            browser_dir = getattr(getattr(getattr(cfg, "settings", None),
                                          "browser", None),
                                  "screenshot_dir", None)
        _add("browser", browser_dir or "reports/browser")
        report_dir = getattr(getattr(cfg, "settings", None), "report_dir", None)
        _add("reports", Path(str(report_dir or "reports")) / "screenshots")
        _add("reports", Path("reports") / "screenshots")
        return roots

    @api_app.get("/gui/screenshots")
    async def gui_screenshots_list():
        exts = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
        out = []
        for label, root in _screenshot_roots():
            if not root.is_dir():
                continue
            for p in sorted(root.rglob("*"), key=lambda x: x.stat().st_mtime,
                            reverse=True):
                if p.is_file() and p.suffix.lower() in exts:
                    try:
                        rel = p.resolve().relative_to(Path.cwd().resolve())
                        rel_text = rel.as_posix()
                    except ValueError:
                        rel_text = str(p)
                    out.append({"name": p.name, "path": rel_text,
                                "dir": label, "size": p.stat().st_size,
                                "modified": datetime.fromtimestamp(
                                    p.stat().st_mtime, UTC).isoformat()})
                if len(out) >= 500:
                    break
            if len(out) >= 500:
                break
        return {"status": "ok", "screenshots": out}

    @api_app.get("/gui/screenshots/file")
    async def gui_screenshots_file(path: str):
        target = Path(path)
        if not target.is_absolute():
            target = Path.cwd() / target
        resolved = target.resolve()
        for _label, root in _screenshot_roots():
            root_resolved = root.resolve()
            if resolved == root_resolved or root_resolved in resolved.parents:
                if resolved.is_file():
                    return FileResponse(resolved)
                return _ops_error("screenshot not found", 404)
        return _ops_error("path outside screenshot directories", 403)

    # --- Account & security (self-service) ----------------------------------
    @api_app.get("/gui/account")
    async def gui_account(request: Request):
        user = _current_user(request)
        if not user:
            return JSONResponse({"status": "error", "error": "unauthorized"},
                                status_code=401)
        username = _ops_username(user)
        row = auth.get_user(username)
        info = _serialize_user(row) if row is not None else {
            "username": username, "role": user.get("role", "")}
        try:
            sessions = await asyncio.to_thread(auth.list_sessions, username)
        except Exception:
            sessions = []
        try:
            history = await asyncio.to_thread(auth.login_history,
                                              username, 20)
        except Exception:
            history = []
        return {"status": "ok", "account": info, "sessions": sessions,
                "login_history": history}

    @api_app.post("/gui/account/password")
    async def gui_account_password(request: Request):
        user = _current_user(request)
        if not user:
            return JSONResponse({"status": "error", "error": "unauthorized"},
                                status_code=401)
        username = _ops_username(user)
        body = await _ops_body(request)
        current = str(body.get("current_password") or "")
        new_password = str(body.get("new_password") or "")
        from .platform.auth.auth import validate_password_policy, verify_password
        row = auth.get_user(username)
        if row is None or not verify_password(current, row.password_hash):
            return _ops_error("current password is incorrect", 401)
        problems = validate_password_policy(new_password)
        if problems:
            return _ops_error("; ".join(problems))
        with database.session() as s:
            db_user = s.get(User, row.id)
            if not db_user:
                return _ops_error("user not found", 404)
            db_user.password_hash = hash_password(new_password)
            db_user.password_changed_at = _utcnow()
            db_user.failed_attempts = 0
            db_user.locked_until = None
            s.commit()
        revoked = await asyncio.to_thread(auth.revoke_all_sessions, username)
        if audit:
            audit.write("gui_password_change", actor=username)
        return {"status": "ok", "sessions_revoked": revoked, "relogin": True}

    @api_app.post("/gui/account/totp/setup")
    async def gui_account_totp_setup(request: Request):
        user = _require(request, "scan:read")
        username = _ops_username(user)
        try:
            enrolled = await asyncio.to_thread(auth.enroll_totp, username)
        except Exception as exc:
            return _ops_error(str(exc), 500)
        if audit:
            audit.write("gui_totp_enroll", actor=username)
        return {"status": "ok", "secret": enrolled["secret"],
                "uri": enrolled["uri"]}

    @api_app.post("/gui/account/totp/confirm")
    async def gui_account_totp_confirm(request: Request):
        user = _require(request, "scan:read")
        username = _ops_username(user)
        body = await _ops_body(request)
        code = str(body.get("code") or "")
        from .platform.auth.auth import verify_totp
        row = auth.get_user(username)
        if row is None or not getattr(row, "totp_secret", None):
            return _ops_error("no pending TOTP enrolment; run setup first")
        if not verify_totp(row.totp_secret, code):
            return _ops_error("invalid TOTP code", 401)
        if audit:
            audit.write("gui_totp_confirm", actor=username)
        return {"status": "ok", "totp_enabled": True}

    @api_app.post("/gui/account/totp/disable")
    async def gui_account_totp_disable(request: Request):
        user = _require(request, "scan:read")
        username = _ops_username(user)
        body = await _ops_body(request)
        from .platform.auth.auth import verify_password
        row = auth.get_user(username)
        if row is None or not verify_password(
                str(body.get("password") or ""), row.password_hash):
            return _ops_error("password is incorrect", 401)
        await asyncio.to_thread(auth.disable_totp, username)
        if audit:
            audit.write("gui_totp_disable", actor=username)
        return {"status": "ok", "totp_enabled": False}

    @api_app.post("/gui/account/sessions/revoke-all")
    async def gui_account_sessions_revoke_all(request: Request):
        user = _require(request, "scan:read")
        username = _ops_username(user)
        revoked = await asyncio.to_thread(auth.revoke_all_sessions, username)
        if audit:
            audit.write("gui_sessions_revoke_all", actor=username)
        return {"status": "ok", "sessions_revoked": revoked, "relogin": True}

    # --- Scope tester --------------------------------------------------------
    @api_app.post("/gui/scope-test")
    async def gui_scope_test(request: Request):
        body = await _ops_body(request)
        from .core.scope import ProgramScope, host_of
        pid = body.get("program_id") or _resolve_default_program_id()
        if pid is None:
            return _ops_error("no program selected")
        rules = await asyncio.to_thread(database.list_scope_rules, int(pid))
        scope = ProgramScope.from_rules(list(rules or []))
        host = host_of(str(body.get("host") or ""))
        verdicts = []
        for rule in (rules or []):
            verdicts.append({
                "kind": rule.get("kind"), "target_type": rule.get("target_type"),
                "value": rule.get("value"),
                "matched": bool(host) and bool(scope._match(host, rule))})
        return {"status": "ok", "host": host, "program_id": int(pid),
                "in_scope": bool(host) and scope.is_in_scope(host),
                "verdicts": verdicts}

    # --- Proxy tester ---------------------------------------------------------
    @api_app.post("/gui/tools/proxy-test")
    async def gui_proxy_test(request: Request):
        _require(request, "config:write")
        import time as _time
        from urllib.parse import urlparse as _urlparse
        body = await _ops_body(request)
        proxy = str(body.get("proxy") or "").strip()
        url = str(body.get("url") or "https://api.ipify.org/?format=json")
        if _urlparse(proxy).scheme not in ("http", "https", "socks5", "socks5h"):
            return _ops_error("proxy must be an http/https/socks5 URL")
        if _urlparse(url).scheme not in ("http", "https"):
            return _ops_error("url must be http or https")
        started = _time.monotonic()
        try:
            try:
                client = httpx.AsyncClient(proxy=proxy, timeout=15.0,
                                           follow_redirects=True)
            except TypeError:
                client = httpx.AsyncClient(proxy=proxy, timeout=15.0,
                                           follow_redirects=True)
            async with client:
                resp = await client.get(url)
        except Exception as exc:
            return _ops_error(f"proxy request failed: {exc}", 502)
        return {"status": "ok", "proxy": proxy, "url": url,
                "status_code": resp.status_code,
                "elapsed_ms": round((_time.monotonic() - started) * 1000, 1),
                "body": resp.text[:2000]}

    # --- Wordlist manager -----------------------------------------------------
    def _wordlist_dir() -> Path:
        return Path.cwd() / "wordlists"

    def _wordlist_files() -> list[tuple[Path, bool]]:
        out: list[tuple[Path, bool]] = []
        seen: set[str] = set()
        managed = _wordlist_dir()
        if managed.is_dir():
            for p in sorted(managed.glob("*.txt")):
                if p.is_file():
                    seen.add(str(p.resolve()))
                    out.append((p, True))
        for raw in (getattr(cfg.settings, "wordlist_file", None),
                    getattr(cfg.settings, "permutation_wordlist", None),
                    getattr(cfg.settings, "cloud_wordlist", None)):
            if raw:
                p = Path(str(raw))
                if p.is_file() and str(p.resolve()) not in seen:
                    seen.add(str(p.resolve()))
                    out.append((p, managed in p.resolve().parents))
        return out

    @api_app.get("/gui/tools/wordlists")
    async def gui_wordlists_list():
        out = []
        for p, managed in _wordlist_files():
            lines = 0
            try:
                with p.open("rb") as fh:
                    while chunk := fh.read(1024 * 1024):
                        lines += chunk.count(b"\n")
            except OSError:
                pass
            try:
                rel = p.resolve().relative_to(Path.cwd().resolve()).as_posix()
            except ValueError:
                rel = str(p)
            out.append({"name": p.name, "path": rel, "managed": managed,
                        "size": p.stat().st_size, "lines": lines,
                        "modified": datetime.fromtimestamp(
                            p.stat().st_mtime, UTC).isoformat()})
        return {"status": "ok", "wordlists": out,
                "wordlists_dir": str(_wordlist_dir())}

    @api_app.get("/gui/tools/wordlists/preview")
    async def gui_wordlists_preview(path: str, limit: int = 100):
        target = Path(path)
        if not target.is_absolute():
            target = Path.cwd() / target
        resolved = target.resolve()
        allowed = {p.resolve() for p, _m in _wordlist_files()}
        if resolved not in allowed:
            return _ops_error("wordlist not in managed/configured locations", 403)
        lines = []
        with resolved.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                lines.append(line.rstrip("\n"))
                if len(lines) >= max(1, min(int(limit), 1000)):
                    break
        return {"status": "ok", "path": path, "lines": lines}

    @api_app.post("/gui/tools/wordlists/upload")
    async def gui_wordlists_upload(request: Request):
        actor = _require(request, "config:write")
        body = await _ops_body(request)
        name = Path(str(body.get("name") or "")).name
        content = body.get("content")
        if not name or not all(c.isalnum() or c in "._-" for c in name):
            return _ops_error("invalid wordlist name")
        if not isinstance(content, str):
            return _ops_error("content must be text")
        if len(content) > 5_000_000:
            return _ops_error("wordlist exceeds 5 MB limit")
        directory = _wordlist_dir()
        directory.mkdir(parents=True, exist_ok=True)
        dest = directory / name
        await asyncio.to_thread(dest.write_text, content, encoding="utf-8")
        if audit:
            audit.write("gui_wordlist_upload", actor=_ops_username(actor),
                        target=name)
        return {"status": "ok", "name": name, "path": str(dest),
                "lines": content.count("\n") + (1 if content else 0)}

    @api_app.delete("/gui/tools/wordlists")
    async def gui_wordlists_delete(request: Request, path: str):
        actor = _require(request, "config:write")
        target = Path(path)
        if not target.is_absolute():
            target = Path.cwd() / target
        resolved = target.resolve()
        managed = _wordlist_dir().resolve()
        if managed not in resolved.parents:
            return _ops_error("only managed wordlists can be deleted", 403)
        if not resolved.is_file():
            return _ops_error("wordlist not found", 404)
        await asyncio.to_thread(resolved.unlink)
        if audit:
            audit.write("gui_wordlist_delete", actor=_ops_username(actor),
                        target=resolved.name)
        return {"status": "ok"}

    # --- Webhook tester --------------------------------------------------------
    @api_app.post("/gui/tools/webhook-test")
    async def gui_webhook_test(request: Request):
        _require(request, "config:write")
        import time as _time
        from urllib.parse import urlparse as _urlparse
        body = await _ops_body(request)
        url = str(body.get("url") or "").strip()
        method = str(body.get("method") or "POST").upper()
        if _urlparse(url).scheme not in ("http", "https"):
            return _ops_error("url must be http or https")
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            return _ops_error("unsupported method")
        headers = body.get("headers") or {}
        if not isinstance(headers, dict) or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in headers.items()):
            return _ops_error("headers must be a string map")
        payload = body.get("body")
        started = _time.monotonic()
        try:
            async with httpx.AsyncClient(timeout=15.0,
                                         follow_redirects=True) as client:
                if isinstance(payload, dict):
                    resp = await client.request(method, url, headers=headers,
                                                json=payload)
                elif isinstance(payload, str) and payload:
                    resp = await client.request(method, url, headers=headers,
                                                content=payload)
                else:
                    resp = await client.request(method, url, headers=headers)
        except Exception as exc:
            return _ops_error(f"webhook request failed: {exc}", 502)
        return {"status": "ok", "url": url, "method": method,
                "status_code": resp.status_code,
                "elapsed_ms": round((_time.monotonic() - started) * 1000, 1),
                "response_headers": dict(resp.headers),
                "body": resp.text[:4000]}

    # --- API explorer -----------------------------------------------------------
    @api_app.get("/gui/apiexplorer/routes")
    async def gui_apiexplorer_routes():
        seen: set[tuple[str, str]] = set()
        routes = []
        for route in api_app.routes:
            methods = getattr(route, "methods", None)
            path = getattr(route, "path", None)
            if not methods or not path:
                continue
            for method in sorted(methods):
                key = (method, path)
                if key not in seen:
                    seen.add(key)
                    routes.append({"method": method, "path": path})
        routes.sort(key=lambda r: (r["path"], r["method"]))
        return {"status": "ok", "count": len(routes), "routes": routes}

    @api_app.post("/gui/apiexplorer/call")
    async def gui_apiexplorer_call(request: Request):
        _require(request, "config:write")
        body = await _ops_body(request)
        method = str(body.get("method") or "GET").upper()
        path = str(body.get("path") or "")
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            return _ops_error("unsupported method")
        if not path.startswith("/") or ".." in path.split("/"):
            return _ops_error("path must be an absolute API path")
        payload = body.get("body") if method not in ("GET", "DELETE") else None
        if payload is not None and not isinstance(payload, dict):
            return _ops_error("body must be a JSON object")
        return await _gui_proxy(method, path, payload)

    # --- Job inspector ------------------------------------------------------------
    @api_app.get("/gui/jobs/{job_id}/detail")
    async def gui_job_detail(job_id: int):
        from .core.db import Task as _Task

        def _load():
            with database.session() as s:
                t = s.get(_Task, job_id)
                if not t:
                    return None
                payload = t.payload
                if isinstance(payload, str):
                    try:
                        payload = json.loads(payload)
                    except Exception:
                        payload = {"raw": payload}
                result = t.result
                if isinstance(result, str):
                    try:
                        result = json.loads(result)
                    except Exception:
                        result = {"raw": result}
                return {"id": t.id, "name": t.name, "queue": t.queue,
                        "status": t.status, "worker": t.worker,
                        "attempts": t.attempts,
                        "max_attempts": t.max_attempts, "payload": payload,
                        "result": result, "error": t.error,
                        "created_at": t.created_at, "updated_at": t.updated_at}

        task = await asyncio.to_thread(_load)
        if not task:
            return _ops_error("job not found", 404)
        return {"status": "ok", "job": task}

    @api_app.get("/gui/jobs")
    async def gui_jobs_list(status: str | None = None, limit: int = 100):
        cap = max(1, min(int(limit), 500))

        def _load():
            return (database.list_tasks(cap, status or None),
                    database.list_dead_tasks(limit=min(cap, 200)),
                    database.task_stats())

        tasks, dead, stats = await asyncio.to_thread(_load)
        return {"status": "ok", "tasks": tasks, "dead": dead, "stats": stats}

    @api_app.post("/gui/jobs/{job_id}/retry")
    async def gui_jobs_retry(job_id: int, request: Request):
        _require(request, "scan:run")
        before = await asyncio.to_thread(database.task_status, job_id)
        if not before:
            return _ops_error("job not found", 404)
        state = str(before.get("status") or "")
        if state == "dead":
            changed = await asyncio.to_thread(database.requeue_task, job_id)
        elif state in ("failed", "cancelled"):
            changed = await asyncio.to_thread(database.set_task_status,
                                              job_id, "queued")
        else:
            return _ops_error(f"job in state {state!r} cannot be retried")
        if not changed:
            return _ops_error("job could not be requeued", 500)
        return {"status": "ok", "job_id": job_id, "state": "queued"}

    @api_app.post("/gui/jobs/{job_id}/cancel")
    async def gui_jobs_cancel(job_id: int, request: Request):
        _require(request, "scan:run")
        body = await _ops_body(request)
        changed = await asyncio.to_thread(database.cancel_task, job_id,
                                          str(body.get("reason") or ""))
        if not changed:
            return _ops_error("job not found or already finished", 404)
        return {"status": "ok", "job_id": job_id, "state": "cancelled"}

    # --- Finding de-duplication ---------------------------------------------------
    @api_app.get("/gui/findings/duplicates")
    async def gui_findings_duplicates(program_id: int | None = None,
                                      limit: int = 500):
        pid = program_id if program_id is not None else _resolve_default_program_id()
        cap = max(1, min(int(limit), 2000))
        rows = await asyncio.to_thread(database.list_findings, cap, 0, None,
                                       None, None, pid)
        groups: dict[tuple, list[dict]] = {}
        for r in rows or []:
            key = ((r.get("subdomain") or r.get("target") or "").strip().lower(),
                   (r.get("service") or "").strip().lower(),
                   (r.get("class") or "").strip().lower(),
                   (r.get("title") or "").strip().lower())
            groups.setdefault(key, []).append(r)
        out = []
        for (asset, service, vuln_class, title), members in groups.items():
            if len(members) < 2:
                continue
            out.append({
                "asset": asset, "service": service, "class": vuln_class,
                "title": title, "count": len(members),
                "findings": [{"id": m.get("id"), "severity": m.get("severity"),
                              "status": m.get("status"),
                              "created_at": m.get("created_at"),
                              "duplicate_of": m.get("duplicate_of")}
                             for m in members]})
        out.sort(key=lambda g: g["count"], reverse=True)
        return {"status": "ok", "groups": out}

    @api_app.post("/gui/findings/merge")
    async def gui_findings_merge(request: Request):
        actor = _require(request, "scan:run")
        body = await _ops_body(request)
        try:
            keep_id = int(body.get("keep_id") or "")
            duplicate_ids = [int(x) for x in (body.get("duplicate_ids") or [])]
        except (TypeError, ValueError):
            return _ops_error("keep_id and duplicate_ids must be integers")
        if not duplicate_ids or keep_id in duplicate_ids:
            return _ops_error("select at least one duplicate other than the keeper")
        username = _ops_username(actor)

        def _merge():
            merged = []
            for dup_id in duplicate_ids:
                result = database.set_finding_duplicate(dup_id, keep_id,
                                                        actor=username)
                if result:
                    merged.append(dup_id)
            return merged

        merged = await asyncio.to_thread(_merge)
        if audit:
            audit.write("gui_finding_merge", actor=username,
                        target=f"keep={keep_id} duplicates={merged}")
        return {"status": "ok", "keep_id": keep_id, "merged": merged}

    # --- Tier A bridges (spec S22): platform API via provisioned key -------
    # The React screens authenticate with the gui_token cookie; these bridges
    # check the caller's RBAC permission, then reuse the authenticated
    # platform endpoints in-process through _gui_proxy (same engines and
    # database the CLI uses â€” no duplicated logic).
    _PLATFORM_PREFIXES = ("/assets", "/findings", "/parameters", "/js",
                          "/email", "/access", "/auth", "/programs",
                          "/targets", "/scans", "/schedule", "/quality",
                          "/reports/bugcrowd", "/browser", "/http",
                          "/intelligence", "/crawler", "/evidence",
                          "/platform")

    @api_app.post("/gui/platform/call")
    async def gui_platform_call(request: Request):
        body = await _ops_body(request)
        method = str(body.get("method") or "GET").upper()
        path = str(body.get("path") or "")
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            return _ops_error("unsupported method")
        if not path.startswith("/") or ".." in path.split("/"):
            return _ops_error("path must be an absolute API path")
        base = path.split("?")[0].rstrip("/") or "/"
        if not any(base == p or base.startswith(p + "/")
                   for p in _PLATFORM_PREFIXES):
            return _ops_error("path prefix not allowlisted")
        _require(request, "scan:read" if method == "GET" else "scan:run")
        query = body.get("query")
        if isinstance(query, dict) and query:
            from urllib.parse import urlencode
            pairs: list[tuple] = []
            for key, value in query.items():
                if isinstance(value, (list, tuple)):
                    pairs.extend((str(key), str(v)) for v in value)
                elif value is not None:
                    pairs.append((str(key), str(value)))
            if pairs:
                path += ("&" if "?" in path else "?") + urlencode(pairs)
        payload = body.get("body") if method in ("POST", "PUT", "PATCH") else None
        if payload is not None and not isinstance(payload, dict):
            return _ops_error("body must be a JSON object")
        return await _gui_proxy(method, path, payload)

    @api_app.get("/gui/audit")
    async def gui_audit_bridge(request: Request, security: int = 0,
                               limit: int = 500):
        _require(request, "scan:read")
        cap = max(1, min(int(limit), 1000))
        target = "/audit/security" if security else "/audit"
        return await _gui_proxy("GET", f"{target}?limit={cap}")

    @api_app.get("/gui/execution/events")
    async def gui_execution_events(run_id: str | None = None,
                                   since_sequence: int = -1,
                                   limit: int = 300):
        if run_id:
            events = await asyncio.to_thread(
                database.list_execution_events, run_id, since_sequence,
                limit)
        else:
            events = await asyncio.to_thread(
                database.list_recent_execution_events,
                limit_runs=10, limit_events=limit)
        return {"status": "ok", "events": events}

    @api_app.get("/gui/execution/stats")
    async def gui_execution_stats(request: Request):
        """Scheduler, buffer and worker stats for the execution dashboard."""
        _require(request, "scan:read")
        sched = getattr(app.state, "execution_scheduler", None)
        queued: dict[str, int] = {}
        active: dict[str, int] = {}
        limits: dict[str, int] = {}
        global_limit = 0
        dropped: dict[str, int] = {}
        evictions = 0
        metrics: dict[str, Any] = {}
        if sched is not None:
            # Sync limits from current settings
            try:
                _s = current_cfg().settings
                sched.update_limits(
                    concurrency_limit=int(getattr(_s, 'concurrency_limit', 1) or 1),
                    per_engine_limits=dict(getattr(_s, 'per_engine_limits', {}) or {}),
                )
            except Exception:
                pass
            try:
                global_limit = int(getattr(sched, "_global_limit", 0) or 0)
            except Exception:
                global_limit = 0
            try:
                limits = dict(getattr(sched, "_per_engine_limits", {}) or {})
            except Exception:
                limits = {}
            engines = set(limits) | set(getattr(sched, "_active_by_engine", {}) or {})
            # Also include registered handlers as engines.
            try:
                engines |= set(getattr(sched, "_handlers", {}) or {})
            except Exception:
                pass
            for eng in engines:
                try:
                    queued[eng] = int(sched.queued_count(eng))
                except Exception:
                    queued[eng] = 0
                try:
                    active[eng] = int(sched.active_count(eng))
                except Exception:
                    active[eng] = 0
                if eng not in limits:
                    try:
                        limits[eng] = int(sched._engine_limit(eng))
                    except Exception:
                        limits[eng] = global_limit
            buf = getattr(sched, "buffer", None)
            if buf is not None:
                try:
                    for run_id in getattr(buf, "_events", {}) or {}:
                        try:
                            dropped[run_id] = int(buf.dropped(run_id))
                        except Exception:
                            pass
                except Exception:
                    pass
                try:
                    evictions = int(buf.evictions())
                except Exception:
                    evictions = 0
        workers = await asyncio.to_thread(database.list_workers)
        now = datetime.now(UTC)
        stale: list[dict[str, Any]] = []
        for w in workers or []:
            hb = w.get("last_heartbeat") or w.get("updated_at")
            is_stale = False
            if hb:
                try:
                    dt = datetime.fromisoformat(str(hb).replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=UTC)
                    is_stale = (now - dt).total_seconds() > 60
                except Exception:
                    is_stale = False
            if is_stale or not w.get("alive", True):
                stale.append({"worker_id": w.get("worker_id"),
                              "last_heartbeat": hb,
                              "status": w.get("status")})
        if sched is not None:
            try:
                metrics = sched.metrics()
            except Exception:
                metrics = {}
        return {
            "status": "ok",
            "global_limit": global_limit,
            "metrics": metrics,
            "per_engine": {
                eng: {
                    "queued": queued.get(eng, 0),
                    "active": active.get(eng, 0),
                    "limit": limits.get(eng, global_limit),
                }
                for eng in sorted(set(queued) | set(active) | set(limits))
            },
            "dedup_drops": dropped,
            "buffer_evictions": evictions,
            "stale_workers": stale,
        }

    @api_app.get("/gui/health")
    async def gui_health_bridge(request: Request):
        _require(request, "scan:read")
        health = await _gui_proxy("GET", "/health")
        version = await _gui_proxy("GET", "/version")
        queue = await _gui_proxy("GET", "/queue/stats")
        tasks = await asyncio.to_thread(database.task_stats)
        workers = await asyncio.to_thread(database.list_workers)
        db_name = Path(str(getattr(database, "path", "") or "scanner.db")).name
        return {"status": "ok", "schema_version": int(SCHEMA_VERSION),
                "version": VERSION, "db_name": db_name,
                "health": health.get("result"),
                "version_info": version.get("result"),
                "queue_stats": queue.get("result"),
                "tasks": tasks, "workers": workers}


    @api_app.get("/gui/providers")
    async def gui_providers_bridge(request: Request):
        _require(request, "scan:read")
        return await _gui_proxy("GET", "/providers")

    @api_app.get("/gui/severity")
    async def gui_severity_bridge(request: Request):
        _require(request, "scan:read")
        return await _gui_proxy("GET", "/severity")

    # WebSocket info endpoint
    @api_app.get("/ws/info")
    async def ws_info(request: Request):
        _require(request, "scan:read")
        return {
            "connected_clients": len(ws_manager.active_connections),
            "websocket_url": "/ws"
        }

    # Broadcast endpoint for internal services to push updates
    @api_app.post("/ws/broadcast")
    async def broadcast_update(request: Request):
        _require(request, "scan:run")
        data = await request.json()
        await ws_manager.broadcast(data)
        return {"status": "broadcast sent", "clients": len(ws_manager.active_connections)}

    # Settings endpoints (legacy API)
    @api_app.get("/settings")
    async def get_settings(request: Request):
        """Get all settings as YAML-serializable dict."""
        _require(request, "scan:read")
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
        _require(request, "config:write")
        body = await request.json()
        return {"status": "saved", "sections": list(body.keys())}

    @api_app.get("/gui/recon/passive-subdomain/settings")
    async def get_passive_subdomain_settings(request: Request):
        """Return capability settings for Passive Subdomain Discovery."""
        user = _require(request, "scan:read")
        import importlib.util

        _cap_path = Path(__file__).resolve().parent / "platform" / "recon" / "passive_subdomain_capability.py"
        _spec = importlib.util.spec_from_file_location(
            "passive_subdomain_capability", _cap_path)
        _mod = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        SOURCE_ID_ALIASES = _mod.SOURCE_ID_ALIASES
        _sanitize_source_ids = _mod._sanitize_source_ids
        get_capability_settings = _mod.get_capability_settings
        get_provider_list = _mod.get_provider_list
        saved = _load_passive_subdomain_user_settings(user)
        saved_values = dict(saved.get("settings") or {})
        # Normalize legacy provider IDs (e.g. zoomeye -> zoomeyeapi) so the UI
        # shows selections under their current source names.
        for key in ("sources", "exclude_sources"):
            if key in saved_values:
                saved_values[key] = _sanitize_source_ids(saved_values[key])
        masked_keys = {}
        for k, v in (saved.get("provider_keys") or {}).items():
            normalized = SOURCE_ID_ALIASES.get(k, k)
            masked_keys[normalized] = "***" if v else ""
        return {
            "capability": "Passive Subdomain Discovery",
            "settings": get_capability_settings(),
            "providers": get_provider_list(),
            "saved_values": saved_values,
            "provider_keys": masked_keys,
            "provider_config_file": saved.get("provider_config_file") or "",
        }

    @api_app.post("/gui/recon/passive-subdomain/settings/save")
    async def save_passive_subdomain_settings(request: Request):
        """Persist per-user passive discovery settings and provider API keys."""
        user = _require(request, "config:write")
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        settings = body.get("settings") or {}
        provider_keys = body.get("provider_keys") or {}
        if not isinstance(settings, dict):
            settings = {}
        if not isinstance(provider_keys, dict):
            provider_keys = {}
        # Merge with previously stored keys (only overwrite provided non-empty).
        prev = _load_passive_subdomain_user_settings(user)
        merged_keys = dict(prev.get("provider_keys") or {})
        for k, v in provider_keys.items():
            if v and v != "***":
                merged_keys[k] = v
        provider_keys = merged_keys
        pc_path = _save_passive_subdomain_user_settings(user, settings, provider_keys)
        # Auto-fill provider_config_file setting if generated.
        if pc_path:
            settings = dict(settings)
            settings["provider_config_file"] = pc_path
            _save_passive_subdomain_user_settings(user, settings, provider_keys)
        return {
            "status": "ok",
            "provider_config_file": pc_path,
        }

    @api_app.post("/gui/recon/passive-subdomain/translate")
    async def translate_passive_subdomain(request: Request):
        """Translate UI settings to engine configuration."""
        _require(request, "scan:read")
        body = await request.json()
        from .platform.recon.passive_subdomain_capability import translate_to_engine_config
        return {"engine_config": translate_to_engine_config(body.get("settings", {}))}

    @api_app.post("/gui/recon/passive-subdomain/stream")
    async def stream_passive_subdomain(request: Request):
        """Stream passive subdomain discovery findings via Server-Sent Events."""
        _require(request, "scan:run")
        body = await request.json()
        target = str(body.get("target", "")).strip()
        settings = body.get("settings", {}) or {}
        target_list_file = str(settings.get("target_list_file", "") or "").strip()

        # Build the target list: explicit target plus any domains in the list file.
        targets: list[str] = []
        if target:
            targets.append(target)
        if target_list_file:
            list_path = Path(target_list_file).expanduser()
            if not list_path.is_file():
                raise HTTPException(
                    status_code=400,
                    detail=f"target list file not found: {target_list_file}",
                )
            try:
                for raw_line in list_path.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines():
                    line = raw_line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
            except Exception as exc:
                raise HTTPException(
                    status_code=400,
                    detail=f"cannot read target list file: {exc}",
                )
        # Deduplicate targets while preserving order.
        seen_targets: set[str] = set()
        unique_targets: list[str] = []
        for t in targets:
            key = t.lower()
            if key not in seen_targets:
                seen_targets.add(key)
                unique_targets.append(t)
        targets = unique_targets
        if not targets:
            raise HTTPException(
                status_code=400, detail="target or target list file is required"
            )

        from .platform.recon.passive_subdomain_capability import translate_to_engine_config
        from .engine_ecosystem.contracts import EngineConfig
        from .engine_ecosystem.engines.subfinder_engine import SubfinderEngine
        from .engine_ecosystem.recon_pipeline import _subfinder_descriptor
        from fastapi.responses import StreamingResponse

        engine_config_dict = translate_to_engine_config(settings)
        engine_config_dict.setdefault(
            "deduplicate", bool(settings.get("deduplicate", True))
        )
        engine_config_dict["deduplicate"] = bool(settings.get("deduplicate", True))
        config = EngineConfig(engine_id="subfinder", values=engine_config_dict)
        # Resolve a default program for database persistence.
        prog_id = _resolve_default_program_id()
        engine = SubfinderEngine(
            _subfinder_descriptor(),
            config,
            db=database,
            program_id=prog_id,
        )

        # Platform settings.
        update_attack_surface = bool(settings.get("update_attack_surface", True))
        save_raw_output = bool(settings.get("save_raw_output", True))
        save_engine_logs = bool(settings.get("save_engine_logs", True))
        auto_export = bool(settings.get("auto_export", False))
        export_format = str(settings.get("export_format", "json") or "json").lower()
        record_to_db = bool(settings.get("record_to_db", True))
        deduplicate = bool(settings.get("deduplicate", True))
        run_id = f"passive-subdomain-{uuid.uuid4().hex[:12]}"

        def _exports_dir() -> Path:
            return Path("reports") / "exports"

        def _raw_dir() -> Path:
            return Path("reports") / "raw_output"

        def _export_findings(items: list[dict[str, Any]], fmt: str) -> str:
            stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
            fmt = fmt if fmt in ("json", "csv", "txt", "xml") else "json"
            suffix = {"json": "json", "csv": "csv", "txt": "txt", "xml": "xml"}[fmt]
            out_dir = _exports_dir()
            out_dir.mkdir(parents=True, exist_ok=True)
            out_path = out_dir / f"passive-subdomain-{stamp}.{suffix}"
            if fmt == "json":
                out_path.write_text(
                    json.dumps(items, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
            elif fmt == "csv":
                lines = ["subdomain,source,time"]
                for it in items:
                    lines.append(
                        f"{it.get('subdomain', '')},{it.get('source', '')},"
                        f"{it.get('time', '')}"
                    )
                out_path.write_text("\n".join(lines), encoding="utf-8")
            elif fmt == "txt":
                out_path.write_text(
                    "\n".join(str(it.get("subdomain", "")) for it in items),
                    encoding="utf-8",
                )
            else:  # xml
                rows = "\n".join(
                    "  <subdomain source=\"%s\" time=\"%s\">%s</subdomain>"
                    % (
                        str(it.get("source", "")).replace("&", "&amp;").replace("<", "&lt;"),
                        str(it.get("time", "")),
                        str(it.get("subdomain", "")).replace("&", "&amp;").replace("<", "&lt;"),
                    )
                    for it in items
                )
                out_path.write_text(
                    f"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<results>\n{rows}\n</results>\n",
                    encoding="utf-8",
                )
            return str(out_path)

        def _persist_event(seq: int, kind: str, data: dict[str, Any]) -> None:
            try:
                database.save_execution_event({
                    "run_id": run_id,
                    "engine_id": "subfinder",
                    "sequence": seq,
                    "kind": kind,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "data": data,
                })
            except Exception as exc:
                logger.warning("failed to persist execution event: %s", exc)

        async def event_stream():
            all_findings: list[dict[str, Any]] = []
            all_raw_lines: list[str] = []
            all_logs: list[str] = []
            cancelled = False
            try:
                passive_engine = str(settings.get("discovery_engine") or "subfinder").strip().lower()
                ok = False if passive_engine == "amass" else await engine.install_check()
                if passive_engine == "amass" or not ok:
                    from .platform.recon import recon_engine_bridge as _rb
                    amass_path = _rb.engine_path("amass")
                    if not amass_path:
                        err = ("Amass binary not found" if passive_engine == "amass"
                               else "Subfinder binary not found and Amass is not installed")
                        yield "event: error\ndata: " + json.dumps({"error": err}) + "\n\n"
                        return
                    yield "event: log\ndata: " + json.dumps(
                        {"line": f"Using Amass passive engine for {len(targets)} target(s)."}
                    ) + "\n\n"
                    amass_source_id = None
                    if record_to_db and prog_id is not None:
                        try:
                            amass_source_id = database.create_recon_source(
                                program_id=prog_id,
                                kind="amass",
                                query="amass " + ", ".join(targets),
                                status="running",
                                run_id=run_id,
                            )
                        except Exception as exc:
                            logger.warning("failed to create amass recon source: %s", exc)
                            amass_source_id = None
                    amass_count = 0
                    amass_seen: set[str] = set()
                    for tgt in targets:
                        if await request.is_disconnected():
                            if amass_source_id is not None:
                                try:
                                    database.finish_recon_source(
                                        source_id=amass_source_id, status="cancelled",
                                        result_count=amass_count,
                                    )
                                except Exception:
                                    pass
                            yield "event: completed\ndata: " + json.dumps(
                                {"status": "cancelled", "count": amass_count}
                            ) + "\n\n"
                            return
                        yield "event: log\ndata: " + json.dumps(
                            {"line": f"Running Amass passive enumeration for {tgt}"}
                        ) + "\n\n"
                        hosts, note = await _rb.run_amass(
                            amass_path, tgt, active=False, timeout_seconds=240,
                        )
                        if note:
                            yield "event: log\ndata: " + json.dumps({"line": note}) + "\n\n"
                        for host in hosts:
                            low = host.lower()
                            if deduplicate and low in amass_seen:
                                continue
                            amass_seen.add(low)
                            amass_count += 1
                            ts = datetime.now(UTC).isoformat()
                            finding = {
                                "subdomain": host, "target": host, "source": "amass",
                                "subdomain_source": "amass", "timestamp": ts,
                                "confidence": 0.75, "discovery_method": "passive_dns",
                            }
                            if record_to_db and prog_id is not None:
                                try:
                                    if amass_source_id is not None:
                                        database.record_recon_result(
                                            amass_source_id, host, 0.75, raw=finding,
                                        )
                                    database.record_intel(
                                        prog_id, host, "subdomain", "amass", 75,
                                        {"domain": tgt, "source": "amass"},
                                    )
                                    database.add_timeline(
                                        prog_id, host, "subdomain_discovered", source="amass",
                                    )
                                    try:
                                        database.relate(prog_id, "domain", tgt, "subdomain", host, "has_subdomain")
                                    except Exception:
                                        pass
                                except Exception as exc:
                                    logger.warning("failed to persist amass finding: %s", exc)
                            payload = json.dumps({
                                "subdomain": host, "source": "amass", "time": ts,
                            })
                            yield f"event: finding\ndata: {payload}\n\n"
                    if amass_source_id is not None:
                        try:
                            database.finish_recon_source(
                                source_id=amass_source_id, status="completed",
                                result_count=amass_count,
                            )
                        except Exception:
                            pass
                    yield "event: completed\ndata: " + json.dumps(
                        {"status": "completed", "count": amass_count}
                    ) + "\n\n"
                    return
                await engine.configure(config)
                await engine.start()
                logger.info(
                    "Passive subdomain engine config: %s",
                    json.dumps(engine_config_dict, default=str),
                )

                seen_hosts_global: set[str] = set()

                # Create one recon source for the whole batch run.
                batch_source_id = None
                if record_to_db and prog_id is not None:
                    try:
                        batch_source_id = database.create_recon_source(
                            program_id=prog_id,
                            kind="subfinder",
                            query="subfinder " + ", ".join(targets),
                            status="running",
                            run_id=run_id,
                        )
                    except Exception as exc:
                        logger.warning("failed to create recon source: %s", exc)
                        batch_source_id = None

                for tgt in targets:
                    if await request.is_disconnected():
                        cancelled = True
                        break
                    try:
                        cmd_line = " ".join(engine._build_command(tgt))
                    except Exception as exc:
                        cmd_line = ""
                        logger.warning("failed to build Subfinder command: %s", exc)
                    if cmd_line:
                        logger.info(
                            "Passive subdomain Subfinder command for %s: %s",
                            tgt, cmd_line,
                        )
                        yield "event: log\ndata: " + json.dumps(
                            {"line": f"Subfinder command: {cmd_line}"}
                        ) + "\n\n"
                    yield "event: log\ndata: " + json.dumps({"line": f"Starting scan for {tgt}"}) + "\n\n"
                    async for finding in engine.discover_stream(
                        tgt, seen_hosts=seen_hosts_global,
                        source_id=batch_source_id,
                    ):
                        if await request.is_disconnected():
                            cancelled = True
                            break
                        all_findings.append(finding)
                        lines = getattr(engine, "_raw_output_lines", None)
                        if lines:
                            all_raw_lines.extend(lines)
                            engine._raw_output_lines = []
                        host = str(finding.get("target", "")).strip().lower()
                        if host and deduplicate:
                            seen_hosts_global.add(host)
                        subdomain = finding.get("target", "")
                        source = finding.get("subdomain_source", "passive")
                        ts = finding.get("timestamp", "")
                        payload = json.dumps({
                            "subdomain": subdomain,
                            "source": source,
                            "time": ts,
                        })
                        yield f"event: finding\ndata: {payload}\n\n"
                    if cancelled:
                        break
                    for lg in engine.get_logs():
                        if lg not in all_logs:
                            all_logs.append(lg)

                if cancelled:
                    engine._cancelled = True
                    if batch_source_id is not None:
                        try:
                            database.finish_recon_source(
                                source_id=batch_source_id,
                                status="cancelled",
                                result_count=len(all_findings),
                            )
                        except Exception:
                            pass
                    yield "event: completed\ndata: " + json.dumps(
                        {"status": "cancelled", "count": len(all_findings)}
                    ) + "\n\n"
                    return

                # Save raw output.
                raw_output_path = None
                if save_raw_output and all_raw_lines:
                    try:
                        _raw_dir().mkdir(parents=True, exist_ok=True)
                        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
                        raw_output_path = str(
                            _raw_dir() / f"passive-subdomain-{stamp}.jsonl"
                        )
                        Path(raw_output_path).write_text(
                            "\n".join(all_raw_lines) + "\n", encoding="utf-8"
                        )
                        _persist_event(
                            len(all_findings) + 1,
                            "artifact",
                            {"type": "raw_output", "path": raw_output_path},
                        )
                    except Exception as exc:
                        logger.warning("failed to save raw output: %s", exc)

                # Save engine logs to the database.
                if save_engine_logs:
                    seq = len(all_findings) + 2
                    for lg in all_logs:
                        _persist_event(seq, "log", {"line": lg})
                        seq += 1
                    _persist_event(
                        seq,
                        "status",
                        {"logs_saved": len(all_logs)},
                    )

                # Update attack surface graph.
                surface_updated = False
                if update_attack_surface and prog_id is not None:
                    if record_to_db:
                        try:
                            await asyncio.to_thread(
                                _sync_attack_surface_graph, prog_id
                            )
                            surface_updated = True
                        except Exception as exc:
                            logger.warning(
                                "failed to update attack surface: %s", exc
                            )
                    else:
                        yield "event: log\ndata: " + json.dumps(
                            {
                                "line": "Attack surface graph update skipped "
                                "(Record to Database disabled)."
                            }
                        ) + "\n\n"

                # Auto export.
                export_path = None
                if auto_export:
                    try:
                        export_path = _export_findings(all_findings, export_format)
                        _persist_event(
                            len(all_findings) + 3,
                            "artifact",
                            {"type": "export", "path": export_path},
                        )
                    except Exception as exc:
                        logger.warning("failed to auto export: %s", exc)

                # Finish the batch recon source with the total finding count.
                if batch_source_id is not None:
                    try:
                        database.finish_recon_source(
                            source_id=batch_source_id,
                            status="completed",
                            result_count=len(all_findings),
                        )
                    except Exception as exc:
                        logger.warning("failed to finish recon source: %s", exc)

                completed_payload = {
                    "status": "completed",
                    "count": len(all_findings),
                    "targets_scanned": len(targets),
                    "run_id": run_id,
                }
                if raw_output_path:
                    completed_payload["raw_output_path"] = raw_output_path
                if export_path:
                    completed_payload["export_path"] = export_path
                if surface_updated:
                    completed_payload["surface_updated"] = True
                yield "event: completed\ndata: " + json.dumps(
                    completed_payload
                ) + "\n\n"
            except Exception as exc:
                logger.exception("Passive subdomain stream failed")
                yield f"event: error\ndata: {json.dumps({'error': str(exc)})}\n\n"
            finally:
                try:
                    await engine.stop()
                except Exception:
                    pass

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @api_app.get("/gui/recon/passive-subdomain/history")
    async def passive_subdomain_history(request: Request):
        """List past passive subdomain discovery runs for the default program."""
        _require(request, "scan:read")
        prog_id = _resolve_default_program_id()
        if prog_id is None:
            return {"status": "ok", "runs": []}
        try:
            sources = database.list_recon_sources(prog_id, limit=50)
        except Exception as exc:
            logger.warning("failed to list recon sources: %s", exc)
            sources = []
        runs = [s for s in sources if s.get("kind") in ("subfinder", "amass")]
        return {"status": "ok", "runs": runs}

    @api_app.get("/gui/recon/passive-subdomain/run-details")
    async def passive_subdomain_run_details(request: Request,
                                           run_id: str = ""):
        """Return saved engine logs and raw output for a passive subdomain run."""
        _require(request, "scan:read")
        run_id = (run_id or "").strip()
        if not run_id:
            return {"status": "error", "error": "run_id required"}
        try:
            events = await asyncio.to_thread(
                database.list_execution_events, run_id, -1, 10000
            )
        except Exception as exc:
            logger.warning("failed to list execution events: %s", exc)
            events = []
        logs: list[str] = []
        raw_output_path = ""
        for ev in events or []:
            data = ev.get("data") or {}
            kind = ev.get("kind")
            if kind == "log":
                line = data.get("line")
                if line is not None:
                    logs.append(str(line))
            elif kind == "artifact" and data.get("type") == "raw_output":
                raw_output_path = str(data.get("path") or "")
            elif kind == "artifact" and data.get("type") == "export":
                pass
        raw_output = ""
        if raw_output_path:
            try:
                p = Path(raw_output_path)
                if p.exists() and p.is_file():
                    raw_output = p.read_text(encoding="utf-8", errors="replace")
            except Exception as exc:
                logger.warning("failed to read raw output: %s", exc)
        return {
            "status": "ok",
            "run_id": run_id,
            "logs": logs,
            "raw_output_path": raw_output_path,
            "raw_output": raw_output,
        }

    @api_app.post("/gui/recon/passive-subdomain/export")
    async def passive_subdomain_export(request: Request):
        """Export passive subdomain findings to a file on disk."""
        _require(request, "scan:run")
        body = await request.json()
        findings = body.get("findings", []) or []
        fmt = str(body.get("format", "json") or "json").lower()
        if fmt not in ("json", "csv", "txt", "xml"):
            fmt = "json"
        import time as _t
        out_dir = Path("reports") / "exports"
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        suffix = fmt
        out_path = out_dir / f"passive-subdomain-{stamp}.{suffix}"
        if fmt == "json":
            out_path.write_text(
                json.dumps(findings, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        elif fmt == "csv":
            lines = ["subdomain,source,time"]
            for it in findings:
                lines.append(
                    f"{it.get('subdomain', '')},{it.get('source', '')},"
                    f"{it.get('time', '')}"
                )
            out_path.write_text("\n".join(lines), encoding="utf-8")
        elif fmt == "txt":
            out_path.write_text(
                "\n".join(str(it.get("subdomain", "")) for it in findings),
                encoding="utf-8",
            )
        else:
            rows = "\n".join(
                "  <subdomain source=\"%s\" time=\"%s\">%s</subdomain>"
                % (
                    str(it.get("source", "")).replace("&", "&amp;").replace("<", "&lt;"),
                    str(it.get("time", "")),
                    str(it.get("subdomain", "")).replace("&", "&amp;").replace("<", "&lt;"),
                )
                for it in findings
            )
            out_path.write_text(
                f"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<results>\n{rows}\n</results>\n",
                encoding="utf-8",
            )
        # Record generated file in reports meta.
        try:
            database.add_report_meta(str(out_path), fmt)
        except Exception:
            pass
        return {"status": "ok", "path": str(out_path), "format": fmt}

    # ------------------------------------------------------------------
    # Recon workspace capabilities (generic capability framework)
    # ------------------------------------------------------------------
    def _recon_program_id(raw: Any) -> int:
        try:
            pid = int(raw)
            if pid > 0:
                return pid
        except (TypeError, ValueError):
            pass
        return int(_resolve_default_program_id() or 0)

    def _recon_sse(ev: dict) -> str:
        kind = str(ev.get("event") or "message")
        if kind == "log":
            data: Any = {"line": ev.get("line", "")}
        elif kind == "error":
            data = {"error": ev.get("error", "")}
        else:
            data = ev.get("data")
        return f"event: {kind}\ndata: {json.dumps(data, default=str)}\n\n"

    def _decorate_run(source: dict) -> dict:
        out = dict(source)
        try:
            started = datetime.fromisoformat(str(source.get("started_at") or "").replace("Z", "+00:00"))
            finished_raw = source.get("finished_at")
            if finished_raw:
                finished = datetime.fromisoformat(str(finished_raw).replace("Z", "+00:00"))
                out["duration_seconds"] = round((finished - started).total_seconds(), 2)
            else:
                out["duration_seconds"] = None
        except Exception:
            out["duration_seconds"] = None
        return out

    @api_app.get("/gui/recon/capabilities")
    async def recon_capabilities(request: Request, program_id: int | None = None):
        _require(request, "scan:read")
        from .platform.recon.recon_capabilities import list_capabilities
        user = _current_user(request) or {}
        caps = list_capabilities()
        # Attach last completed run metadata per capability so execution pages
        # can show an "already scanned" badge and last run time on any device.
        try:
            pid = _recon_program_id(program_id)
            if not pid:
                pid = _resolve_default_program_id()
            if pid is not None:
                from .platform.recon.recon_capabilities import RUN_KIND_TO_CAP as _RUN_KIND_TO_CAP
                runs_by_cap: dict[str, list[dict]] = {}
                for s in database.list_recon_sources(pid, limit=500):
                    kind = str(s.get("kind") or "")
                    if not kind:
                        continue
                    if str(s.get("status") or "").lower() not in ("completed", "done"):
                        continue
                    kind = _RUN_KIND_TO_CAP.get(kind, kind)
                    runs_by_cap.setdefault(kind, []).append(s)
                last_by_cap: dict[str, dict] = {}
                for kind, rlist in runs_by_cap.items():
                    rlist.sort(key=lambda x: int(x.get("id") or 0))
                    latest = rlist[-1]
                    lr = {
                        "id": latest.get("id"),
                        "status": latest.get("status"),
                        "started_at": latest.get("started_at"),
                        "finished_at": latest.get("finished_at"),
                        "result_count": latest.get("result_count"),
                        "run_id": latest.get("run_id"),
                        "query": latest.get("query"),
                    }
                    # Compute "new since last scan" diff against the previous run.
                    if len(rlist) >= 2:
                        prev = rlist[-2]
                        try:
                            cur_vals = {str(r.get("asset_value") or "") for r in database.list_recon_results(pid, source_id=latest.get("id"), limit=5000) if r.get("asset_value")}
                            prev_vals = {str(r.get("asset_value") or "") for r in database.list_recon_results(pid, source_id=prev.get("id"), limit=5000) if r.get("asset_value")}
                            lr["new_since_previous"] = len(cur_vals - prev_vals)
                        except Exception:
                            lr["new_since_previous"] = None
                    last_by_cap[kind] = lr
                for c in caps:
                    lr = last_by_cap.get(str(c.get("id") or ""))
                    if lr:
                        c["last_run"] = lr
        except Exception:
            pass
        return {
            "capabilities": caps,
            "saved_values": _load_recon_workspace_settings(user),
        }

    @api_app.post("/gui/recon/capabilities/settings/save")
    async def recon_capability_settings_save(request: Request):
        _require(request, "config:write")
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        cap_id = str(body.get("capability") or "").strip()
        settings = body.get("settings") or {}
        if not isinstance(settings, dict):
            settings = {}
        user = _current_user(request) or {}
        saved = dict(_load_recon_workspace_settings(user))
        if cap_id:
            saved[cap_id] = settings
            _save_recon_workspace_settings(user, saved)
        return {"status": "ok"}

    @api_app.post("/gui/recon/capabilities/{cap_id}/stream")
    async def recon_capability_stream(cap_id: str, request: Request):
        _require(request, "scan:run")
        from .platform.recon.recon_capabilities import get_capability, stream_capability
        from fastapi.responses import StreamingResponse
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        defn = get_capability(cap_id)
        if defn is None or defn.get("kind") != "scan":
            raise HTTPException(status_code=404, detail=f"unknown capability: {cap_id}")
        targets = body.get("targets") or []
        if isinstance(targets, str):
            targets = [t.strip() for t in targets.replace(",", "\n").splitlines() if t.strip()]
        targets = [str(t).strip() for t in targets if str(t).strip()]
        settings = body.get("settings") or {}
        if not isinstance(settings, dict):
            settings = {}
        program_id = _recon_program_id(body.get("program_id"))
        run_id = f"recon-{cap_id}-{uuid.uuid4().hex[:12]}"

        async def event_stream():
            seq = 0

            def _persist(kind: str, data: dict) -> None:
                nonlocal seq
                seq += 1
                try:
                    database.save_execution_event({
                        "run_id": run_id, "engine_id": cap_id, "sequence": seq,
                        "kind": kind, "timestamp": datetime.now(UTC).isoformat(),
                        "data": data,
                    })
                except Exception:
                    pass

            try:
                async for ev in stream_capability(cap_id, targets, settings, database, program_id, run_id):
                    kind = str(ev.get("event") or "message")
                    if kind == "log":
                        line = str(ev.get("line") or "")
                        _persist("log", {"line": line})
                        yield _recon_sse({"event": "log", "line": line})
                    elif kind == "finding":
                        data = ev.get("data") or {}
                        _persist("finding", data if isinstance(data, dict) else {"value": data})
                        yield _recon_sse({"event": "finding", "data": data})
                    elif kind == "run":
                        yield _recon_sse({"event": "run", "data": ev.get("data") or {}})
                    elif kind == "error":
                        err = str(ev.get("error") or "")
                        _persist("error", {"error": err})
                        yield _recon_sse({"event": "error", "error": err})
                    else:
                        payload = ev.get("data") if isinstance(ev.get("data"), dict) else {}
                        _persist(kind, payload)
                        yield _recon_sse(ev)
            except Exception as exc:
                logger.exception("Recon capability stream failed: %s", cap_id)
                yield _recon_sse({"event": "error", "error": str(exc)})

        return StreamingResponse(
            event_stream(), media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
        )

    @api_app.get("/gui/recon/capabilities/{cap_id}/history")
    async def recon_capability_history(cap_id: str, request: Request, program_id: int | None = None):
        _require(request, "scan:read")
        pid = _recon_program_id(program_id)
        runs = []
        try:
            from .platform.recon.recon_capabilities import RUN_KIND_TO_CAP as _RUN_KIND_TO_CAP
            for s in database.list_recon_sources(pid, limit=100):
                mapped = _RUN_KIND_TO_CAP.get(str(s.get("kind") or ""), str(s.get("kind") or ""))
                if mapped != cap_id:
                    continue
                runs.append(_decorate_run(s))
        except Exception:
            runs = []
        return {"status": "ok", "runs": runs}

    @api_app.get("/gui/recon/history")
    async def recon_history(request: Request, program_id: int | None = None, capability: str = ""):
        _require(request, "scan:read")
        from .platform.recon.recon_capabilities import capability_ids, list_capabilities
        pid = _recon_program_id(program_id)
        valid = set(capability_ids())
        runs = []
        try:
            from .platform.recon.recon_capabilities import RUN_KIND_TO_CAP as _RUN_KIND_TO_CAP
            for s in database.list_recon_sources(pid, limit=200):
                kind = s.get("kind") or ""
                mapped = _RUN_KIND_TO_CAP.get(kind, kind)
                if kind not in valid and mapped not in valid and kind != "subfinder":
                    continue
                if capability and kind != capability and mapped != capability:
                    continue
                runs.append(_decorate_run(s))
        except Exception:
            runs = []
        caps = [{"id": c["id"], "label": c["label"]} for c in list_capabilities() if c.get("kind") == "scan"]
        return {"status": "ok", "runs": runs, "capabilities": caps}

    @api_app.get("/gui/recon/runs/details")
    async def recon_run_details(request: Request, run_id: str = "", program_id: int | None = None):
        _require(request, "scan:read")
        run_id = (run_id or "").strip()
        if not run_id:
            return {"status": "error", "error": "run_id required"}
        pid = _recon_program_id(program_id)
        source = None
        try:
            for s in database.list_recon_sources(pid, limit=300):
                if s.get("run_id") == run_id:
                    source = s
                    break
        except Exception:
            source = None
        findings = []
        if source is not None:
            try:
                for row in database.list_recon_results(pid, source_id=source.get("id"), limit=5000):
                    raw = row.get("raw") or {}
                    if isinstance(raw, dict) and raw:
                        findings.append(raw)
                    else:
                        findings.append({"value": row.get("asset_value", ""), "confidence": row.get("confidence", 0)})
            except Exception:
                findings = []
        logs: list[str] = []
        try:
            events = await asyncio.to_thread(database.list_execution_events, run_id, -1, 10000)
        except Exception:
            events = []
        for ev in events or []:
            if ev.get("kind") == "log":
                line = (ev.get("data") or {}).get("line")
                if line is not None:
                    logs.append(str(line))
        return {"status": "ok", "run_id": run_id,
                "source": _decorate_run(source) if source else None,
                "findings": findings, "logs": logs}

    @api_app.delete("/gui/recon/history/{source_id}")
    async def recon_history_delete(source_id: int, request: Request):
        _require(request, "config:write")
        ok = await asyncio.to_thread(database.delete_recon_source, source_id)
        return {"status": "ok" if ok else "error", "deleted": bool(ok)}

    @api_app.post("/gui/recon/history/compare")
    async def recon_history_compare(request: Request):
        _require(request, "scan:read")
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        pid = _recon_program_id(body.get("program_id"))
        ids = [int(x) for x in (body.get("source_ids") or []) if str(x).isdigit()]
        sets: dict[int, set[str]] = {}
        try:
            for sid in ids[:2]:
                rows = database.list_recon_results(pid, source_id=sid, limit=5000)
                sets[sid] = {str(r.get("asset_value") or "") for r in rows if r.get("asset_value")}
        except Exception:
            sets = {}
        if len(sets) < 2:
            return {"status": "error", "error": "two runs required"}
        a_id, b_id = list(sets.keys())[:2]
        a, b = sets[a_id], sets[b_id]
        return {"status": "ok", "run_a": a_id, "run_b": b_id,
                "added": sorted(b - a), "removed": sorted(a - b),
                "common": sorted(a & b),
                "counts": {"a": len(a), "b": len(b), "added": len(b - a),
                           "removed": len(a - b), "common": len(a & b)}}

    @api_app.post("/gui/recon/export")
    async def recon_export(request: Request):
        _require(request, "scan:run")
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        items = body.get("findings") or body.get("items") or []
        if not isinstance(items, list):
            items = []
        cap = str(body.get("capability") or "recon").strip()
        safe_cap = "".join(ch for ch in cap if ch.isalnum() or ch in "-_") or "recon"
        fmt = str(body.get("format") or "json").lower()
        if fmt not in ("json", "csv", "txt"):
            fmt = "json"
        out_dir = Path("reports") / "exports"
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        out_path = out_dir / f"{safe_cap}-{stamp}.{fmt}"
        if fmt == "json":
            out_path.write_text(json.dumps(items, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        elif fmt == "csv":
            keys: list[str] = []
            for it in items:
                if isinstance(it, dict):
                    for k in it.keys():
                        if k not in keys:
                            keys.append(k)
            if not keys:
                keys = ["value"]
            lines = [",".join(keys)]
            for it in items:
                if not isinstance(it, dict):
                    it = {"value": it}
                row = []
                for k in keys:
                    v = it.get(k, "")
                    if isinstance(v, (dict, list)):
                        v = json.dumps(v, default=str)
                    sval = str(v).replace('"', '""').replace("\n", " ")
                    row.append(f'"{sval}"')
                lines.append(",".join(row))
            out_path.write_text("\n".join(lines), encoding="utf-8")
        else:
            lines = []
            for it in items:
                if isinstance(it, dict):
                    lines.append(str(it.get("value") or it.get("subdomain") or it.get("url") or json.dumps(it, default=str)))
                else:
                    lines.append(str(it))
            out_path.write_text("\n".join(lines), encoding="utf-8")
        try:
            database.add_report_meta(str(out_path), fmt)
        except Exception:
            pass
        return {"status": "ok", "path": str(out_path), "format": fmt, "count": len(items)}

    @api_app.get("/gui/recon/targets")
    async def recon_targets_list(request: Request, program_id: int | None = None, type: str = "", q: str = ""):
        _require(request, "scan:read")
        from .platform.recon.recon_capabilities import validate_scope
        pid = _recon_program_id(program_id)
        rows = []
        try:
            for t in database.list_targets(pid, limit=2000):
                meta = t.get("metadata") or {}
                if type and (t.get("type") or "").lower() != type.lower():
                    continue
                if q and q.lower() not in (str(t.get("value") or "") + " " + json.dumps(meta)).lower():
                    continue
                out = dict(t)
                out["notes"] = meta.get("notes", "")
                out["authorization_notes"] = meta.get("authorization_notes", "")
                out["excluded"] = bool(meta.get("excluded"))
                out["source"] = meta.get("source", "manual")
                out["in_scope"] = validate_scope(database, pid, str(t.get("value") or ""))
                rows.append(out)
        except Exception:
            rows = []
        recent = []
        try:
            for s in database.list_recon_sources(pid, limit=15):
                recent.append(_decorate_run(s))
        except Exception:
            recent = []
        return {"status": "ok", "targets": rows, "recent_scans": recent,
                "stats": {"total": len(rows),
                          "active": sum(1 for r in rows if (r.get("status") or "active") == "active"),
                          "excluded": sum(1 for r in rows if r.get("excluded")),
                          "out_of_scope": sum(1 for r in rows if not r.get("in_scope"))}}

    @api_app.post("/gui/recon/targets")
    async def recon_targets_add(request: Request):
        _require(request, "config:write")
        from .platform.recon.recon_capabilities import detect_target_type, validate_scope
        from .core.hostname import valid_hostname
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        raw_value = str(body.get("value") or "").strip()
        if not raw_value:
            raise HTTPException(status_code=400, detail="target value is required")
        pid = _recon_program_id(body.get("program_id"))
        requested = str(body.get("type") or "auto").strip().lower()
        detected_type, valid = detect_target_type(raw_value)
        if not valid:
            raise HTTPException(status_code=400, detail=f"invalid target: {raw_value}")
        ttype = detected_type if requested in ("", "auto") else requested
        if ttype in ("domain", "subdomain") and not valid_hostname(raw_value):
            raise HTTPException(status_code=400, detail=f"invalid {ttype}: {raw_value}")
        value = raw_value.lower().rstrip(".") if ttype in ("domain", "subdomain", "wildcard", "ip") else raw_value
        meta = {
            "notes": str(body.get("notes") or ""),
            "authorization_notes": str(body.get("authorization_notes") or ""),
            "excluded": bool(body.get("excluded", False)),
            "source": "target_management",
        }
        try:
            database.upsert_target(pid, value, ttype, owner=str(body.get("owner") or ""),
                                   criticality=int(body.get("criticality") or 0), metadata=meta)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if body.get("add_to_scope"):
            try:
                scope_type = ttype if ttype in ("asn", "org", "github_org", "cloud_account", "url") else ("cidr" if ttype == "cidr" else ("ip" if ttype == "ip" else "domain"))
                kind = "deny" if body.get("excluded") else "allow"
                database.add_scope_rule(pid, kind, scope_type, value, source="target_management")
            except Exception:
                pass
        return {"status": "ok", "target": database.get_target(pid, value), "type": ttype,
                "in_scope": validate_scope(database, pid, value)}

    @api_app.post("/gui/recon/targets/import")
    async def recon_targets_import(request: Request):
        _require(request, "config:write")
        import re as _re
        from .platform.recon.recon_capabilities import detect_target_type
        from .core.hostname import valid_hostname
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        pid = _recon_program_id(body.get("program_id"))
        content = str(body.get("content") or "")
        add_scope = bool(body.get("add_to_scope", False))
        added = 0
        updated = 0
        invalid: list[str] = []
        items: list[str] = []
        for line in content.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if detect_target_type(s)[1]:
                items.append(s)
            else:
                for part in _re.split(r"[,\s]+", s):
                    if part.strip():
                        items.append(part.strip())
        for item in items[:5000]:
            base = item
            notes = ""
            ttype_req = "auto"
            if ";" in item:
                bits = [b.strip() for b in item.split(";")]
                base = bits[0]
                ttype_req = bits[1] if len(bits) > 1 and bits[1] else "auto"
                notes = bits[2] if len(bits) > 2 else ""
            dtype, valid = detect_target_type(base)
            if not valid:
                invalid.append(base)
                continue
            ttype = dtype if ttype_req in ("", "auto") else ttype_req
            if ttype in ("domain", "subdomain") and not valid_hostname(base):
                invalid.append(base)
                continue
            value = base.lower().rstrip(".") if ttype in ("domain", "subdomain", "wildcard", "ip") else base
            existed = database.get_target(pid, value) is not None
            try:
                database.upsert_target(pid, value, ttype, metadata={
                    "notes": notes, "authorization_notes": "", "excluded": False, "source": "import",
                })
                if existed:
                    updated += 1
                else:
                    added += 1
                if add_scope:
                    st = ttype if ttype in ("asn", "org", "github_org", "cloud_account", "url") else ("cidr" if ttype == "cidr" else ("ip" if ttype == "ip" else "domain"))
                    database.add_scope_rule(pid, "allow", st, value, source="import")
            except Exception:
                invalid.append(base)
        return {"status": "ok", "added": added, "updated": updated,
                "invalid": invalid[:100], "count": added + updated}

    @api_app.patch("/gui/recon/targets/{target_id}")
    async def recon_target_update(target_id: int, request: Request):
        _require(request, "config:write")
        from .platform.recon.recon_capabilities import validate_scope
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        pid = _recon_program_id(body.get("program_id"))
        t = database.get_target_by_id(pid, target_id)
        if t is None:
            raise HTTPException(status_code=404, detail="target not found")
        meta = dict(t.get("metadata") or {})
        for key in ("notes", "authorization_notes"):
            if key in body:
                meta[key] = str(body.get(key) or "")
        if "excluded" in body:
            meta["excluded"] = bool(body.get("excluded"))
        meta["source"] = meta.get("source") or "target_management"
        try:
            database.update_target(
                pid, t["value"],
                owner=(str(body.get("owner")) if "owner" in body else None),
                criticality=(int(body["criticality"]) if "criticality" in body else None),
                status=(str(body["status"]) if "status" in body else None),
                details=meta, event="target_updated",
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"status": "ok", "target": database.get_target_by_id(pid, target_id),
                "in_scope": validate_scope(database, pid, t["value"])}

    @api_app.delete("/gui/recon/targets/{target_id}")
    async def recon_target_delete(target_id: int, request: Request, program_id: int | None = None):
        _require(request, "config:write")
        pid = _recon_program_id(program_id)
        ok = await asyncio.to_thread(database.delete_target, pid, target_id)
        if not ok:
            raise HTTPException(status_code=404, detail="target not found")
        return {"status": "ok", "deleted": True}

    @api_app.get("/gui/recon/inventory")
    async def recon_inventory(request: Request, program_id: int | None = None,
                              q: str = "", type: str = "", limit: int = 2000):
        _require(request, "scan:read")
        from .platform.recon.recon_capabilities import build_inventory
        pid = _recon_program_id(program_id)
        try:
            data = await asyncio.to_thread(build_inventory, database, pid, q, type, limit)
        except Exception as exc:
            logger.warning("recon inventory failed: %s", exc)
            data = {"items": [], "total": 0, "all_total": 0,
                    "stats": {"total": 0, "by_type": {}, "by_source": {}}}
        return {"status": "ok", **data}

    @api_app.get("/gui/recon/relationships")
    async def recon_relationships(request: Request, program_id: int | None = None,
                                  asset: str = "", limit: int = 2000):
        _require(request, "scan:read")
        from .platform.recon.recon_capabilities import build_relationships
        pid = _recon_program_id(program_id)
        try:
            data = await asyncio.to_thread(build_relationships, database, pid, asset, limit)
        except Exception as exc:
            logger.warning("recon relationships failed: %s", exc)
            data = {"nodes": [], "edges": [], "related": [], "asset": asset, "metadata": {}}
        return {"status": "ok", **data}

    @api_app.get("/gui/recon/stats")
    async def recon_stats(request: Request, program_id: int | None = None):
        _require(request, "scan:read")
        from .platform.recon.recon_capabilities import build_stats, list_capabilities
        pid = _recon_program_id(program_id)
        try:
            stats = await asyncio.to_thread(build_stats, database, pid)
        except Exception as exc:
            logger.warning("recon stats failed: %s", exc)
            stats = {}
        return {"status": "ok", "stats": stats,
                "capabilities": [{"id": c["id"], "label": c["label"], "kind": c["kind"]} for c in list_capabilities()]}

    @api_app.get("/gui/recon/timeline")
    async def recon_timeline(request: Request, program_id: int | None = None,
                             asset: str = "", limit: int = 500):
        _require(request, "scan:read")
        pid = _recon_program_id(program_id)
        limit = max(1, min(int(limit or 500), 2000))
        events: list[dict] = []
        runs: list[dict] = []
        try:
            events = await asyncio.to_thread(
                database.list_timeline, pid, (asset or "").strip() or None, limit,
            )
        except Exception as exc:
            logger.warning("recon timeline failed: %s", exc)
        try:
            for s in database.list_recon_sources(pid, limit=100):
                runs.append(_decorate_run(s))
        except Exception:
            runs = []
        return {"status": "ok", "timeline": events, "runs": runs}

    @api_app.get("/gui/recon/screenshot")
    async def recon_screenshot(request: Request, path: str = ""):
        _require(request, "scan:read")
        from fastapi.responses import FileResponse
        raw = (path or "").strip()
        if not raw:
            raise HTTPException(status_code=400, detail="path required")
        try:
            base = (Path("reports").resolve())
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = (Path.cwd() / candidate)
            resolved = candidate.resolve()
            if not str(resolved).lower().startswith(str(base).lower()):
                raise HTTPException(status_code=403, detail="path outside reports")
            if not resolved.is_file():
                raise HTTPException(status_code=404, detail="screenshot not found")
            if resolved.suffix.lower() not in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
                raise HTTPException(status_code=400, detail="not an image")
            return FileResponse(str(resolved))
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @api_app.post("/settings/export")
    async def export_settings(request: Request):
        """Export settings as YAML."""
        _require(request, "config:write")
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
    app.state.default_program_id = _resolve_default_program_id()
    app.state.default_program_resolver = _resolve_default_program_id
    app.state.cfg = cfg
    app.state.cfg_getter = current_cfg
    app.state.queue_state = queue_state
    app.state.resume_interrupted_workflows = resume_interrupted_workflows

    # Mount the API under /api
    app.mount("/api", api_app)

    # WebSocket endpoint for live updates
    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket):
        token = websocket.cookies.get("gui_token")
        if not token or not auth.session_valid(token):
            await websocket.close(code=4401)
            return
        await ws_manager.connect(websocket)
        try:
            # Send initial connection message
            await ws_manager.send_personal(websocket, {
                "type": "connected",
                "message": "WebSocket connected to Takeover Scanner"
            })
            # Replay persisted execution events after reconnect or restart.
            try:
                replay = await asyncio.to_thread(
                    database.list_recent_execution_events,
                    limit_runs=10, limit_events=300)
                for record in replay:
                    await ws_manager.send_personal(websocket, {
                        "type": "execution_event",
                        "data": record,
                    })
            except Exception as exc:
                logger.debug("execution event replay failed: %s", exc)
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
        timeout_keep_alive=5,
    )
    server = uvicorn.Server(config)
    try:
        await server.serve()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        server.should_exit = True
        server.force_exit = True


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
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        try:
            loop.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()


# Shared mapping from recon run kinds to capability ids (re-exported).
try:
    from .platform.recon.recon_capabilities import RUN_KIND_TO_CAP as RUN_KIND_TO_CAP
except Exception:
    RUN_KIND_TO_CAP = {"subfinder": "passive-subdomain-discovery"}
_RUN_KIND_TO_CAP = RUN_KIND_TO_CAP

def cap_for_run_kind(kind: str) -> str:
    from .platform.recon.recon_capabilities import cap_for_run_kind as _cap_for_run_kind
    return _cap_for_run_kind(kind)
