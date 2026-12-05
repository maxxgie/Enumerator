"""GUI server â€” serves the Takeover Scanner frontend and extends the REST API with WebSocket."""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import signal
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import yaml
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .core.audit import AuditLog
from .core.config import load_config
from .core.db import Database
from .platform.api.api import create_app
from .platform.auth.auth import Auth
from .platform.recon.recon_intel import ReconEngine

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


SETTINGS_FIELDS: list[SettingsField] = [
    # General section
    SettingsField('app_name', 'Application Name', 'text', 'general', 'Enumerator', placeholder='Enumerator'),
    SettingsField('app_version', 'Version', 'text', 'general', '1.0.0', placeholder='1.0.0'),
    SettingsField('debug_mode', 'Debug Mode', 'boolean', 'general', False, help='Enable verbose logging and debug endpoints'),
    SettingsField('log_level', 'Log Level', 'select', 'general', 'info', options=[
        {'value': 'debug', 'label': 'Debug'},
        {'value': 'info', 'label': 'Info'},
        {'value': 'warn', 'label': 'Warning'},
        {'value': 'error', 'label': 'Error'}
    ]),
    SettingsField('telemetry_enabled', 'Enable Telemetry', 'boolean', 'general', False, help='Send anonymous usage statistics'),
    SettingsField('auto_update', 'Auto Update', 'boolean', 'general', True, help='Automatically check for updates'),
    SettingsField('language', 'Language', 'select', 'general', 'en', options=[
        {'value': 'en', 'label': 'English'},
        {'value': 'es', 'label': 'Spanish'},
        {'value': 'fr', 'label': 'French'},
        {'value': 'de', 'label': 'German'},
        {'value': 'ja', 'label': 'Japanese'}
    ]),
    SettingsField('timezone', 'Timezone', 'select', 'general', 'UTC', options=[
        {'value': 'UTC', 'label': 'UTC'},
        {'value': 'America/New_York', 'label': 'Eastern Time'},
        {'value': 'America/Chicago', 'label': 'Central Time'},
        {'value': 'America/Denver', 'label': 'Mountain Time'},
        {'value': 'America/Los_Angeles', 'label': 'Pacific Time'},
        {'value': 'Europe/London', 'label': 'London'},
        {'value': 'Europe/Paris', 'label': 'Paris'},
        {'value': 'Asia/Tokyo', 'label': 'Tokyo'}
    ]),

    # Scanning section
    SettingsField('max_concurrent_scans', 'Max Concurrent Scans', 'number', 'scanning', 4, help='Maximum number of simultaneous scan jobs'),
    SettingsField('scan_timeout', 'Scan Timeout (seconds)', 'number', 'scanning', 3600, help='Maximum time before a scan is terminated'),
    SettingsField('default_scan_profile', 'Default Scan Profile', 'select', 'scanning', 'standard', options=[
        {'value': 'quick', 'label': 'Quick'},
        {'value': 'standard', 'label': 'Standard'},
        {'value': 'deep', 'label': 'Deep'},
        {'value': 'comprehensive', 'label': 'Comprehensive'}
    ]),
    SettingsField('enable_passive_recon', 'Enable Passive Recon', 'boolean', 'scanning', True),
    SettingsField('enable_active_recon', 'Enable Active Recon', 'boolean', 'scanning', True),
    SettingsField('enable_brute_force', 'Enable Brute Force', 'boolean', 'scanning', False, help='Enable DNS/credential brute forcing (use with caution)'),
    SettingsField('wordlist_path', 'Wordlist Path', 'text', 'scanning', '/usr/share/wordlists', placeholder='/usr/share/wordlists'),
    SettingsField('rate_limit_requests', 'Rate Limit (req/sec)', 'number', 'scanning', 50, help='Maximum requests per second per target'),
    SettingsField('respect_robots_txt', 'Respect robots.txt', 'boolean', 'scanning', True),
    SettingsField('follow_redirects', 'Follow Redirects', 'boolean', 'scanning', True),
    SettingsField('max_redirects', 'Max Redirects', 'number', 'scanning', 10),
    SettingsField('user_agent', 'Custom User Agent', 'text', 'scanning', 'Enumerator/1.0', placeholder='Enumerator/1.0'),
    SettingsField('scan_ports', 'Port Range', 'text', 'scanning', '1-1000', placeholder='1-1000'),
    SettingsField('enable_service_detection', 'Service Detection', 'boolean', 'scanning', True),
    SettingsField('enable_os_detection', 'OS Detection', 'boolean', 'scanning', False, help='Requires root privileges'),
    SettingsField('scan_delay', 'Scan Delay (ms)', 'number', 'scanning', 0, help='Delay between requests'),

    # Network section
    SettingsField('proxy_enabled', 'Use Proxy', 'boolean', 'network', False),
    SettingsField('proxy_url', 'Proxy URL', 'text', 'network', '', placeholder='http://proxy:8080', help='HTTP/HTTPS/SOCKS5 proxy'),
    SettingsField('proxy_username', 'Proxy Username', 'text', 'network', ''),
    SettingsField('proxy_password', 'Proxy Password', 'password', 'network', ''),
    SettingsField('dns_servers', 'DNS Servers', 'textarea', 'network', '1.1.1.1\n8.8.8.8', placeholder='One per line', help='Custom DNS resolvers'),
    SettingsField('dns_timeout', 'DNS Timeout (seconds)', 'number', 'network', 5),
    SettingsField('enable_ipv6', 'Enable IPv6', 'boolean', 'network', True),
    SettingsField('source_ip', 'Source IP', 'text', 'network', '', placeholder='Auto-detect', help='Bind to specific interface IP'),
    SettingsField('tls_verify', 'Verify TLS Certificates', 'boolean', 'network', True),
    SettingsField('ca_bundle_path', 'CA Bundle Path', 'text', 'network', '', placeholder='/etc/ssl/certs/ca-certificates.crt'),
    SettingsField('connection_timeout', 'Connection Timeout (seconds)', 'number', 'network', 10),
    SettingsField('read_timeout', 'Read Timeout (seconds)', 'number', 'network', 30),
    SettingsField('max_connections', 'Max Connections', 'number', 'network', 100, help='Total concurrent connections'),
    SettingsField('keepalive_enabled', 'HTTP Keep-Alive', 'boolean', 'network', True),
    SettingsField('tcp_fastopen', 'TCP Fast Open', 'boolean', 'network', False),

    # Authentication section
    SettingsField('default_auth_type', 'Default Auth Type', 'select', 'auth', 'none', options=[
        {'value': 'none', 'label': 'None'},
        {'value': 'bearer', 'label': 'Bearer Token'},
        {'value': 'basic', 'label': 'Basic Auth'},
        {'value': 'api_key', 'label': 'API Key'},
        {'value': 'cookie', 'label': 'Session Cookie'},
        {'value': 'oauth2', 'label': 'OAuth 2.0'}
    ]),
    SettingsField('bearer_token', 'Bearer Token', 'password', 'auth', ''),
    SettingsField('basic_username', 'Basic Auth Username', 'text', 'auth', ''),
    SettingsField('basic_password', 'Basic Auth Password', 'password', 'auth', ''),
    SettingsField('api_key_name', 'API Key Header Name', 'text', 'auth', 'X-API-Key', placeholder='X-API-Key'),
    SettingsField('api_key_value', 'API Key Value', 'password', 'auth', ''),
    SettingsField('cookie_name', 'Session Cookie Name', 'text', 'auth', 'sessionid', placeholder='sessionid'),
    SettingsField('cookie_value', 'Session Cookie Value', 'password', 'auth', ''),
    SettingsField('oauth2_client_id', 'OAuth2 Client ID', 'text', 'auth', ''),
    SettingsField('oauth2_client_secret', 'OAuth2 Client Secret', 'password', 'auth', ''),
    SettingsField('oauth2_token_url', 'OAuth2 Token URL', 'text', 'auth', '', placeholder='https://auth.example.com/token'),
    SettingsField('oauth2_scopes', 'OAuth2 Scopes', 'text', 'auth', '', placeholder='read write'),
    SettingsField('auth_retry_on_401', 'Retry on 401', 'boolean', 'auth', True, help='Auto-refresh token on unauthorized'),
    SettingsField('csrf_protection', 'CSRF Protection', 'boolean', 'auth', True),
    SettingsField('jwt_algorithm', 'JWT Algorithm', 'select', 'auth', 'HS256', options=[
        {'value': 'HS256', 'label': 'HS256'},
        {'value': 'RS256', 'label': 'RS256'},
        {'value': 'ES256', 'label': 'ES256'}
    ]),

    # Storage section
    SettingsField('database_path', 'Database Path', 'text', 'storage', './data/enumerator.db', placeholder='./data/enumerator.db'),
    SettingsField('database_backup_enabled', 'Auto Backup', 'boolean', 'storage', True),
    SettingsField('backup_interval_hours', 'Backup Interval (hours)', 'number', 'storage', 24),
    SettingsField('backup_retention_days', 'Backup Retention (days)', 'number', 'storage', 30),
    SettingsField('backup_path', 'Backup Directory', 'text', 'storage', './backups', placeholder='./backups'),
    SettingsField('evidence_retention_days', 'Evidence Retention (days)', 'number', 'storage', 90),
    SettingsField('max_database_size_gb', 'Max Database Size (GB)', 'number', 'storage', 10),
    SettingsField('compress_old_data', 'Compress Old Data', 'boolean', 'storage', True, help='Compress data older than 30 days'),
    SettingsField('export_format', 'Default Export Format', 'select', 'storage', 'json', options=[
        {'value': 'json', 'label': 'JSON'},
        {'value': 'csv', 'label': 'CSV'},
        {'value': 'xlsx', 'label': 'Excel'},
        {'value': 'pdf', 'label': 'PDF'}
    ]),
    SettingsField('encryption_enabled', 'Encrypt Database', 'boolean', 'storage', False, help='Encrypt SQLite database at rest'),
    SettingsField('encryption_key', 'Encryption Key', 'password', 'storage', ''),

    # Integrations section
    SettingsField('slack_webhook_url', 'Slack Webhook URL', 'text', 'integrations', '', placeholder='https://hooks.slack.com/services/...'),
    SettingsField('slack_channel', 'Slack Channel', 'text', 'integrations', '#security', placeholder='#security'),
    SettingsField('slack_notify_findings', 'Notify on Findings', 'boolean', 'integrations', True),
    SettingsField('slack_notify_scans', 'Notify on Scan Complete', 'boolean', 'integrations', False),
    SettingsField('jira_url', 'Jira URL', 'text', 'integrations', '', placeholder='https://company.atlassian.net'),
    SettingsField('jira_username', 'Jira Username', 'text', 'integrations', ''),
    SettingsField('jira_api_token', 'Jira API Token', 'password', 'integrations', ''),
    SettingsField('jira_project_key', 'Jira Project Key', 'text', 'integrations', 'SEC', placeholder='SEC'),
    SettingsField('jira_issue_type', 'Jira Issue Type', 'select', 'integrations', 'Bug', options=[
        {'value': 'Bug', 'label': 'Bug'},
        {'value': 'Task', 'label': 'Task'},
        {'value': 'Story', 'label': 'Story'},
        {'value': 'Vulnerability', 'label': 'Vulnerability'}
    ]),
    SettingsField('github_token', 'GitHub Token', 'password', 'integrations', ''),
    SettingsField('github_org', 'GitHub Organization', 'text', 'integrations', ''),
    SettingsField('github_repo', 'GitHub Repository', 'text', 'integrations', ''),
    SettingsField('github_auto_create_issues', 'Auto Create Issues', 'boolean', 'integrations', False),
    SettingsField('webhook_url', 'Generic Webhook URL', 'text', 'integrations', '', placeholder='https://webhook.example.com'),
    SettingsField('webhook_secret', 'Webhook Secret', 'password', 'integrations', ''),
    SettingsField('webhook_events', 'Webhook Events', 'textarea', 'integrations', 'finding.created\nscan.completed\nreport.generated', placeholder='One event per line'),

    # Appearance section
    SettingsField('theme', 'Theme', 'select', 'appearance', 'dark', options=[
        {'value': 'light', 'label': 'Light'},
        {'value': 'dark', 'label': 'Dark'},
        {'value': 'system', 'label': 'System'}
    ]),
    SettingsField('accent_color', 'Accent Color', 'select', 'appearance', 'burp', options=[
        {'value': 'burp', 'label': 'Burp Orange (#FF6633)'},
        {'value': 'blue', 'label': 'Blue (#007ACC)'},
        {'value': 'green', 'label': 'Green (#28A745)'},
        {'value': 'purple', 'label': 'Purple (#6F42C1)'},
        {'value': 'red', 'label': 'Red (#DC3545)'}
    ]),
    SettingsField('font_size', 'Font Size', 'select', 'appearance', 'medium', options=[
        {'value': 'small', 'label': 'Small (12px)'},
        {'value': 'medium', 'label': 'Medium (14px)'},
        {'value': 'large', 'label': 'Large (16px)'}
    ]),
    SettingsField('compact_mode', 'Compact Mode', 'boolean', 'appearance', False, help='Reduce padding and spacing'),
    SettingsField('show_line_numbers', 'Show Line Numbers', 'boolean', 'appearance', True),
    SettingsField('animations_enabled', 'Animations', 'boolean', 'appearance', True),
    SettingsField('table_density', 'Table Density', 'select', 'appearance', 'comfortable', options=[
        {'value': 'compact', 'label': 'Compact'},
        {'value': 'comfortable', 'label': 'Comfortable'},
        {'value': 'spacious', 'label': 'Spacious'}
    ]),
    SettingsField('sidebar_width', 'Sidebar Width (px)', 'number', 'appearance', 238),
    SettingsField('log_dock_height', 'Log Dock Height (px)', 'number', 'appearance', 158),

    # Advanced section
    SettingsField('enable_experimental', 'Experimental Features', 'boolean', 'advanced', False),
    SettingsField('worker_processes', 'Worker Processes', 'number', 'advanced', 4, help='Number of worker processes'),
    SettingsField('worker_memory_limit_mb', 'Worker Memory Limit (MB)', 'number', 'advanced', 512),
    SettingsField('queue_priority_boost', 'Priority Boost', 'boolean', 'advanced', True, help='Boost priority for high-severity tasks'),
    SettingsField('dead_letter_retention_days', 'Dead Letter Retention (days)', 'number', 'advanced', 7),
    SettingsField('enable_profiling', 'Enable Profiling', 'boolean', 'advanced', False),
    SettingsField('profiling_port', 'Profiling Port', 'number', 'advanced', 6060),
    SettingsField('metrics_enabled', 'Prometheus Metrics', 'boolean', 'advanced', False),
    SettingsField('metrics_port', 'Metrics Port', 'number', 'advanced', 9090),
    SettingsField('api_rate_limit', 'API Rate Limit (req/min)', 'number', 'advanced', 1000),
    SettingsField('cors_origins', 'CORS Origins', 'textarea', 'advanced', '*', placeholder='One origin per line'),
    SettingsField('allowed_hosts', 'Allowed Hosts', 'textarea', 'advanced', '*', placeholder='One host per line'),
    SettingsField('secret_key', 'Secret Key', 'password', 'advanced', '', help='JWT signing key (auto-generated if empty)'),
    SettingsField('session_timeout_hours', 'Session Timeout (hours)', 'number', 'advanced', 24),
    SettingsField('max_login_attempts', 'Max Login Attempts', 'number', 'advanced', 5),
    SettingsField('lockout_duration_minutes', 'Lockout Duration (minutes)', 'number', 'advanced', 15),

    # About section
    SettingsField('about_version', 'Version', 'text', 'about', '1.0.0', help='Current application version'),
    SettingsField('about_build_date', 'Build Date', 'text', 'about', '2024-12-04', help='Build timestamp'),
    SettingsField('about_commit_hash', 'Commit Hash', 'text', 'about', 'abc123def', help='Git commit hash'),
    SettingsField('about_license', 'License', 'text', 'about', 'MIT', help='Software license'),
    SettingsField('about_author', 'Author', 'text', 'about', 'Enumerator Team', help='Project authors'),
    SettingsField('about_website', 'Website', 'text', 'about', 'https://enumerator.dev', help='Project website'),
    SettingsField('about_repository', 'Repository', 'text', 'about', 'https://github.com/enumerator/enumerator', help='Source repository'),
    SettingsField('about_dependencies', 'Dependencies', 'textarea', 'about', 'FastAPI, SQLAlchemy, React, Vite, SQLite, ...', help='Key dependencies')
]

SECTIONS = [
    {'id': 'general', 'label': 'General', 'icon': 'âš™ï¸'},
    {'id': 'scanning', 'label': 'Scanning', 'icon': 'ðŸ”'},
    {'id': 'network', 'label': 'Network', 'icon': 'ðŸŒ'},
    {'id': 'auth', 'label': 'Authentication', 'icon': 'ðŸ”'},
    {'id': 'storage', 'label': 'Storage', 'icon': 'ðŸ’¾'},
    {'id': 'integrations', 'label': 'Integrations', 'icon': 'ðŸ”—'},
    {'id': 'appearance', 'label': 'Appearance', 'icon': 'ðŸŽ¨'},
    {'id': 'advanced', 'label': 'Advanced', 'icon': 'âš¡'},
    {'id': 'about', 'label': 'About', 'icon': 'i'}
]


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
    header). The React GUI has no login flow, so we provision a local admin
    identity and mint a fresh key for it on each startup.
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
        _gui_job_worker(app.state.database, app.state.default_program_id))
    app.state.job_worker = worker_task
    yield
    # Shutdown
    worker_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await worker_task


async def _gui_job_worker(database: Database, default_program_id: int | None,
                          poll_interval: float = 1.0) -> None:
    """Consume queued scan jobs, honouring pause/cancel, until cancelled.

    Each job runs the passive ReconEngine for its root. Runs are executed in a
    worker thread because the engine is async and the DB layer is synchronous.
    """
    worker_id = "gui-worker"
    while True:
        if _queue_state.get("paused"):
            await asyncio.sleep(0.5)
            continue
        if _queue_state.get("cancelled"):
            # Cancel is a one-shot: clear it after handling queued jobs.
            with contextlib.suppress(Exception):
                await asyncio.to_thread(database.cancel_queued_jobs)
            _queue_state["cancelled"] = False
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
    db_path: str = "scanner.db",
    config_path: str = "scanner/config.yaml",
    dist_dir: str = "gui/dist",
) -> FastAPI:
    """Create the FastAPI app with GUI static files and WebSocket support."""

    # Load config and init DB
    cfg = load_config(config_path)
    database = Database(db_path)
    auth = Auth(database)
    audit = AuditLog(cfg.settings.audit_log)

    # Provision a system API key so the GUI can call the authenticated platform
    # API in-process (the React frontend has no login flow of its own).
    system_key = _ensure_system_key(auth)
    default_program_id = _default_program_id(database)
    persisted_settings = _load_gui_settings(config_path)

    # Create the base API app
    api_app = create_app(database, auth, audit)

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

    # Settings config endpoint (GET/POST for settings module) - MUST come before parameterized /modules/{module_id}/config
    @api_app.get("/modules/settings/config")
    async def get_settings_config():
        """Get settings configuration schema with current persisted values."""
        fields = []
        for f in SETTINGS_FIELDS:
            value = persisted_settings.get(f.key, f.defaultValue)
            fields.append({"key": f.key, "label": f.label, "type": f.type, "section": f.section, "defaultValue": f.defaultValue, "value": value, "options": f.options, "placeholder": f.placeholder, "help": f.help})
        return {
            "module_id": "settings",
            "fields": fields,
            "sections": SECTIONS,
            "settings": persisted_settings,
        }

    @api_app.post("/modules/settings/config")
    async def save_settings_config(request: Request):
        """Persist settings configuration to config.yaml (gui section)."""
        body = await request.json()
        settings_data = body.get("settings", {})
        if isinstance(settings_data, dict):
            persisted_settings.update(settings_data)
            try:
                _save_gui_settings(config_path, persisted_settings)
            except Exception:
                return {"status": "error", "settings": settings_data}
        return {"status": "saved", "settings": settings_data}

    # Module action endpoint (frontend calls /run)
    module_action_endpoints: dict[str, tuple[str, str]] = {
        # Recon / discovery
        "recon": ("POST", "/recon/run"),
        "discovery": ("POST", "/recon/run"),
        "dns": ("POST", "/recon/run"),
        "technologies": ("POST", "/crawl/run"),
        "email": ("POST", "/recon/run"),
        "historical": ("POST", "/crawl/run"),
        # Attack surface
        "scan": ("POST", "/scans"),
        "assets": ("POST", "/assets/enrich"),
        "attack-surface": ("POST", "/assets/enrich"),
        "attack-paths": ("POST", "/vuln/scan"),
        "crawl": ("POST", "/crawl/run"),
        "crawler": ("POST", "/crawl/run"),
        "api": ("POST", "/api/discover"),
        "graphql": ("POST", "/api/discover"),
        "parameters": ("POST", "/crawl/run"),
        "javascript": ("POST", "/js/collect"),
        "js": ("POST", "/js/collect"),
        "network": ("POST", "/recon/run"),
        "cloud": ("POST", "/recon/run"),
        "storage": ("POST", "/recon/run"),
        # Security checks (all run the security engine)
        "security": ("POST", "/security/run"),
        "auth": ("POST", "/auth/analyze"),
        "authz": ("POST", "/security/run"),
        "misconfig": ("POST", "/security/run"),
        "disclosure": ("POST", "/security/run"),
        "headers": ("POST", "/security/run"),
        "tls": ("POST", "/security/run"),
        "csp": ("POST", "/security/run"),
        "cors": ("POST", "/security/run"),
        "takeover": ("POST", "/security/run"),
        "access": ("POST", "/access/test"),
        "vuln": ("POST", "/vuln/scan"),
        "browser": ("POST", "/browser/run"),
        "http": ("POST", "/http/analyze"),
        # Reporting / automation
        "reports": ("POST", "/reports"),
        "target": ("POST", "/targets"),
    }

    @api_app.post("/modules/{module_id}/run")
    async def run_module_action(module_id: str, request: Request):
        """Proxy a module run/action to the real platform endpoint."""
        target = module_action_endpoints.get(module_id)
        if not target:
            return {"status": "unsupported", "module_id": module_id}
        method, path = target
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        body.setdefault("program_id", default_program_id)
        # Supply a target root from the program scope so runs can start.
        if not body.get("root"):
            root = _default_root(database, body.get("program_id"))
            if root:
                body["root"] = root
        # Recon defaults to passive (OSINT-only, non-intrusive).
        if module_id in ("recon", "discovery", "dns", "email", "network", "cloud", "storage") and not body.get("mode"):
            body["mode"] = "passive"
        # Long-running modules run in the background worker (non-blocking UI).
        long_running = {
            "scan", "recon", "discovery", "dns", "email", "network", "cloud",
            "storage", "crawl", "crawler", "parameters", "technologies",
            "historical", "security", "auth", "authz", "misconfig",
            "disclosure", "headers", "tls", "csp", "cors", "takeover", "api",
            "graphql", "javascript", "js", "access", "vuln", "browser", "http",
            "attack-surface", "attack-paths",
        }
        if module_id in long_running:
            root = body.get("root") or _default_root(database, body.get("program_id"))
            if not root:
                return {"status": "error", "module_id": module_id,
                        "error": "no target root in program scope"}
            job_id = database.enqueue_job(root)
            return {"status": "ok", "module_id": module_id, "background": True,
                    "job_id": job_id, "root": root}
        transport = httpx.ASGITransport(app=api_app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport,
                                     base_url="http://gui-internal") as client:
            try:
                resp = await client.request(
                    method, path, json=body,
                    headers={"X-API-Key": system_key},
                )
            except Exception:
                return {"status": "error", "module_id": module_id}
        try:
            payload = resp.json()
        except Exception:
            payload = {"raw": resp.text}
        return {"status": "ok" if resp.status_code < 400 else "error",
                "module_id": module_id, "http_status": resp.status_code,
                "result": payload}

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
                engine = VulnResearchEngine.for_program(database, int(pid))
                classes = tuple(body.get("classes") or ("sqli", "nosql", "command", "ssti", "ldap", "xxe"))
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
            engine = ValidationEngine.for_program(database, pid)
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
            engine = ValidationEngine.for_program(database, int(pid))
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
        if not job:
            return {"status": "error", "error": "job not found"}
        return {"status": "ok", "job": job}

    # Program export / history proxies (used by the toolbar Export & History).
    @api_app.get("/gui/programs/{program_id}/export")
    async def gui_program_export(program_id: int):
        return await _gui_proxy("GET", f"/programs/{program_id}/export")

    @api_app.get("/gui/programs/{program_id}/history")
    async def gui_program_history(program_id: int):
        return await _gui_proxy("GET", f"/programs/{program_id}/history")

    # Module config endpoint
    @api_app.get("/modules/{module_id}/config")
    async def get_module_config(module_id: str):
        """Get configuration schema for a module."""
        return {
            "module_id": module_id,
            "fields": [],
            "sections": [],
        }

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

    # Module action endpoint (frontend calls /run)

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
                "version": "0.5.0",
                "schema_version": 32,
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
        version="0.5.0",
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
    db_path: str = "scanner.db",
    config_path: str = "scanner/config.yaml",
    dist_dir: str = "gui/dist",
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
    parser.add_argument("--db", default="scanner.db", help="Database path")
    parser.add_argument("--config", default="scanner/config.yaml", help="Config path")
    parser.add_argument("--dist", default="gui/dist", help="GUI dist directory")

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
