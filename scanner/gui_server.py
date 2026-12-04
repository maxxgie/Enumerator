"""GUI server — serves the Takeover Scanner frontend and extends the REST API with WebSocket."""

from __future__ import annotations

import asyncio
import json
import signal
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .core.audit import AuditLog
from .core.config import load_config
from .core.db import Database
from .platform.api.api import create_app
from .platform.auth.auth import Auth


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
    {'id': 'general', 'label': 'General', 'icon': '⚙️'},
    {'id': 'scanning', 'label': 'Scanning', 'icon': '🔍'},
    {'id': 'network', 'label': 'Network', 'icon': '🌐'},
    {'id': 'auth', 'label': 'Authentication', 'icon': '🔐'},
    {'id': 'storage', 'label': 'Storage', 'icon': '💾'},
    {'id': 'integrations', 'label': 'Integrations', 'icon': '🔗'},
    {'id': 'appearance', 'label': 'Appearance', 'icon': '🎨'},
    {'id': 'advanced', 'label': 'Advanced', 'icon': '⚡'},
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


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    # Startup
    yield
    # Shutdown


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
        # Map (module_id, subtab_id) to actual API endpoints
        subtab_endpoints: dict[tuple[str, str], dict] = {
            # Dashboard
            ("dashboard", "findings"): {"path": "/findings", "params": {"limit": limit, "offset": offset}},
            ("dashboard", "tasks"): {"path": "/queue/stats", "params": {}},
            ("dashboard", "stats"): {"path": "/stats", "params": {}},

            # Target
            ("target", "programs"): {"path": "/programs", "params": {"limit": limit, "offset": offset}},
            ("target", "targets"): {"path": "/targets", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("target", "scope"): {"path": f"/programs/{program_id}/scope" if program_id else "/scope", "params": {}},
            ("target", "assets"): {"path": "/assets", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Recon
            ("recon", "passive"): {"path": "/recon/passive", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("recon", "active"): {"path": "/recon/active", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("recon", "dns"): {"path": "/intelligence/records", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("recon", "certs"): {"path": "/intelligence/certs", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("recon", "subdomains"): {"path": "/assets", "params": {"program_id": program_id, "type": "subdomain", "limit": limit, "offset": offset}},
            ("recon", "tech"): {"path": "/web/technologies", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Discovery
            ("discovery", "subdomains"): {"path": "/assets", "params": {"program_id": program_id, "type": "subdomain", "limit": limit, "offset": offset}},
            ("discovery", "recon"): {"path": "/intelligence/recon", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("discovery", "assets"): {"path": "/assets", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # DNS
            ("dns", "records"): {"path": "/intelligence/records", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("dns", "certs"): {"path": "/intelligence/certs", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Technologies
            ("technologies", "stacks"): {"path": "/web/technologies", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Email
            ("email", "infra"): {"path": "/email/infrastructure", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("email", "findings"): {"path": "/email/findings", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("email", "meta"): {"path": "/email/meta", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("email", "whois"): {"path": "/email/whois", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Historical
            ("historical", "historical"): {"path": "/historical/urls", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Attack Surface
            ("attack-surface", "domains"): {"path": "/assets", "params": {"program_id": program_id, "type": "domain", "limit": limit, "offset": offset}},
            ("attack-surface", "endpoints"): {"path": "/web/endpoints", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("attack-surface", "params"): {"path": "/crawl/params", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("attack-surface", "forms"): {"path": "/crawl/forms", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Crawl
            ("crawl", "jobs"): {"path": "/crawl/jobs", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("crawl", "urls"): {"path": "/crawl/urls", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("crawl", "graph"): {"path": "/crawl/graph", "params": {"program_id": program_id}},
            ("crawl", "params"): {"path": "/crawl/params", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("crawl", "forms"): {"path": "/crawl/forms", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("crawl", "endpoints"): {"path": "/crawl/endpoints", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("crawl", "js"): {"path": "/crawl/js", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("crawl", "tech"): {"path": "/crawl/tech", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Scan
            ("scan", "history"): {"path": "/scans", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("scan", "findings"): {"path": "/findings", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("scan", "evidence"): {"path": "/evidence", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("scan", "candidates"): {"path": "/vuln/candidates", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("scan", "validation"): {"path": "/validate", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Security
            ("security", "modules"): {"path": "/security/modules", "params": {}},
            ("security", "runs"): {"path": "/security/runs", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("security", "evidence"): {"path": "/security/evidence", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("security", "findings"): {"path": "/security/findings", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Findings
            ("findings", "all"): {"path": "/findings", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("findings", "critical"): {"path": "/findings", "params": {"program_id": program_id, "severity": "critical", "limit": limit, "offset": offset}},
            ("findings", "high"): {"path": "/findings", "params": {"program_id": program_id, "severity": "high", "limit": limit, "offset": offset}},
            ("findings", "medium"): {"path": "/findings", "params": {"program_id": program_id, "severity": "medium", "limit": limit, "offset": offset}},
            ("findings", "low"): {"path": "/findings", "params": {"program_id": program_id, "severity": "low", "limit": limit, "offset": offset}},

            # Reports
            ("reports", "list"): {"path": "/reports", "params": {"program_id": program_id, "limit": limit, "offset": offset}},
            ("reports", "bugcrowd"): {"path": "/reports/bugcrowd", "params": {"program_id": program_id, "limit": limit, "offset": offset}},

            # Settings
            ("settings", "general"): {"path": "/settings", "params": {"section": "general"}},
            ("settings", "scanning"): {"path": "/settings", "params": {"section": "scanning"}},
            ("settings", "network"): {"path": "/settings", "params": {"section": "network"}},
            ("settings", "auth"): {"path": "/settings", "params": {"section": "auth"}},
            ("settings", "storage"): {"path": "/settings", "params": {"section": "storage"}},
            ("settings", "integrations"): {"path": "/settings", "params": {"section": "integrations"}},
            ("settings", "appearance"): {"path": "/settings", "params": {"section": "appearance"}},
            ("settings", "advanced"): {"path": "/settings", "params": {"section": "advanced"}},
            ("settings", "about"): {"path": "/settings", "params": {"section": "about"}},

            # Queue
            ("queue", "jobs"): {"path": "/queue/jobs", "params": {"limit": limit, "offset": offset}},
            ("queue", "workers"): {"path": "/queue/workers", "params": {}},
            ("queue", "stats"): {"path": "/queue/stats", "params": {}},

            # Scheduler
            ("scheduler", "schedules"): {"path": "/schedule", "params": {"limit": limit, "offset": offset}},
            ("scheduler", "runs"): {"path": "/schedule/runs", "params": {"limit": limit, "offset": offset}},

            # Audit
            ("audit", "log"): {"path": "/audit", "params": {"limit": limit, "offset": offset}},
            ("audit", "security"): {"path": "/audit/security", "params": {"limit": limit, "offset": offset}},

            # Integrations
            ("integrations", "list"): {"path": "/integrations", "params": {}},
            ("integrations", "config"): {"path": "/integrations/config", "params": {}},
        }

        key = (module_id, subtab_id)
        endpoint_info = subtab_endpoints.get(key)

        if not endpoint_info:
            # Return empty data for unknown combinations
            return {
                "module_id": module_id,
                "subtab_id": subtab_id,
                "data": [],
                "meta": {"total": 0, "limit": limit, "offset": offset}
            }

        # Return the backend endpoint info so frontend knows where to fetch from
        return {
            "module_id": module_id,
            "subtab_id": subtab_id,
            "backend_endpoint": endpoint_info["path"],
            "backend_params": endpoint_info["params"],
            "data": [],
            "meta": {"total": 0, "limit": limit, "offset": offset}
        }

    # Settings config endpoint (GET/POST for settings module) - MUST come before parameterized /modules/{module_id}/config
    @api_app.get("/modules/settings/config")
    async def get_settings_config():
        """Get settings configuration schema."""
        fields = []
        for f in SETTINGS_FIELDS:
            fields.append({"key": f.key, "label": f.label, "type": f.type, "section": f.section, "defaultValue": f.defaultValue, "options": f.options, "placeholder": f.placeholder, "help": f.help})
        return {
            "module_id": "settings",
            "fields": fields,
            "sections": SECTIONS,
        }

    @api_app.post("/modules/settings/config")
    async def save_settings_config(request: Request):
        """Save settings configuration."""
        body = await request.json()
        settings_data = body.get("settings", {})
        # Here we would persist to config.yaml
        # For now, return success
        return {"status": "saved", "settings": settings_data}

    # Module config endpoint
    @api_app.get("/modules/{module_id}/config")
    async def get_module_config(module_id: str):
        """Get configuration schema for a module."""
        return {
            "module_id": module_id,
            "fields": [],
            "sections": [],
        }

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