"""System Configuration, Administration, and Platform Control Layer.

This module provides a centralized configuration system for Enumerator.
All platform behavior is managed through this layer instead of scattered
configuration, hidden settings, or hardcoded values.

Components retrieve settings through the configuration manager.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.system_config")

# ---------------------------------------------------------------------------
# Configuration categories
# ---------------------------------------------------------------------------

class ConfigCategory(str, Enum):
    ENGINE = "engine"
    WORKER = "worker"
    SCHEDULER = "scheduler"
    WORKFLOW = "workflow"
    DATABASE = "database"
    LOGGING = "logging"
    PERFORMANCE = "performance"
    SECURITY = "security"
    BACKUP = "backup"
    GENERAL = "general"


class ConfigValueType(str, Enum):
    STRING = "string"
    INT = "int"
    FLOAT = "float"
    BOOL = "bool"
    LIST = "list"
    DICT = "dict"
    PATH = "path"
    ENUM = "enum"


# ---------------------------------------------------------------------------
# Configuration entry
# ---------------------------------------------------------------------------

@dataclass
class ConfigEntry:
    """A single configuration entry."""

    key: str = ""
    value: Any = None
    default_value: Any = None
    value_type: ConfigValueType = ConfigValueType.STRING
    category: ConfigCategory = ConfigCategory.GENERAL
    description: str = ""
    validation_rules: Dict[str, Any] = field(default_factory=dict)
    requires_restart: bool = False
    sensitive: bool = False  # mask in logs/GUI
    read_only: bool = False
    last_modified: float = field(default_factory=time.monotonic)
    modified_by: str = ""
    env_var: Optional[str] = None  # environment variable override (e.g. ENUMERATOR_LOG_LEVEL)

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        val = self.value
        if mask_sensitive and self.sensitive:
            val = "***"
        return {
            "key": self.key,
            "value": val,
            "default_value": self.default_value,
            "value_type": self.value_type.value,
            "category": self.category.value,
            "description": self.description,
            "validation_rules": dict(self.validation_rules),
            "requires_restart": self.requires_restart,
            "sensitive": self.sensitive,
            "read_only": self.read_only,
            "last_modified": self.last_modified,
            "modified_by": self.modified_by,
        }

    def validate(self) -> Tuple[bool, str]:
        """Validate the current value. Returns (ok, error_message)."""
        rules = self.validation_rules
        if "min" in rules and self.value is not None:
            try:
                if float(self.value) < float(rules["min"]):
                    return False, f"value must be >= {rules['min']}"
            except (ValueError, TypeError):
                return False, "value must be numeric"
        if "max" in rules and self.value is not None:
            try:
                if float(self.value) > float(rules["max"]):
                    return False, f"value must be <= {rules['max']}"
            except (ValueError, TypeError):
                return False, "value must be numeric"
        if "allowed" in rules and self.value is not None:
            if self.value not in rules["allowed"]:
                return False, f"value must be one of {rules['allowed']}"
        if "required" in rules and rules["required"] and self.value is None:
            return False, "value is required"
        if self.value_type == ConfigValueType.PATH and self.value:
            path = str(self.value)
            if "must_exist" in rules and rules["must_exist"] and not os.path.exists(path):
                return False, f"path does not exist: {path}"
        if self.value_type == ConfigValueType.INT and self.value is not None:
            try:
                int(self.value)
            except (ValueError, TypeError):
                return False, "value must be an integer"
        if self.value_type == ConfigValueType.FLOAT and self.value is not None:
            try:
                float(self.value)
            except (ValueError, TypeError):
                return False, "value must be a number"
        if self.value_type == ConfigValueType.BOOL and self.value is not None:
            if not isinstance(self.value, bool) and str(self.value).lower() not in ("true", "false", "1", "0"):
                return False, "value must be boolean"
        return True, ""


# ---------------------------------------------------------------------------
# Configuration manager
# ---------------------------------------------------------------------------

class ConfigurationManager:
    """Centralized configuration manager.

    Loads, validates, stores, and distributes configuration entries.
    Components register for change notifications.
    """

    def __init__(self, storage_path: Optional[str] = None):
        self.storage_path = storage_path
        self._entries: Dict[str, ConfigEntry] = {}
        self._lock = threading.RLock()
        self._listeners: Dict[str, List[Callable[[str, Any, Any], None]]] = {}
        self._global_listeners: List[Callable[[str, Any, Any], None]] = []
        self._change_log: List[Dict[str, Any]] = []
        self._max_change_log = 1000

        # load defaults
        self._register_defaults()

        # load from storage if available
        if storage_path and os.path.exists(storage_path):
            self._load_from_file(storage_path)

        # apply environment variable overrides (env > file > default)
        self._apply_env_overrides()

    # -- registration --------------------------------------------------------

    def register(self, entry: ConfigEntry) -> None:
        """Register a configuration entry."""
        with self._lock:
            if entry.key in self._entries:
                # preserve existing value if set
                existing = self._entries[entry.key]
                if existing.value is not None:
                    entry.value = existing.value
            self._entries[entry.key] = entry

    def register_many(self, entries: List[ConfigEntry]) -> None:
        for e in entries:
            self.register(e)

    def _register_defaults(self) -> None:
        """Register default configuration entries."""
        defaults = self._default_entries()
        self.register_many(defaults)

    def _default_entries(self) -> List[ConfigEntry]:
        return [
            # -- General --
            ConfigEntry(key="general.platform_name", value="Enumerator", default_value="Enumerator",
                       value_type=ConfigValueType.STRING, category=ConfigCategory.GENERAL,
                       description="Platform display name"),
            ConfigEntry(key="general.debug_mode", value=False, default_value=False,
                       value_type=ConfigValueType.BOOL, category=ConfigCategory.GENERAL,
                       description="Enable debug mode"),
            ConfigEntry(key="general.data_dir", value="", default_value="",
                       value_type=ConfigValueType.PATH, category=ConfigCategory.GENERAL,
                       description="Data storage directory"),
            ConfigEntry(key="general.max_concurrent_scans", value=3, default_value=3,
                       value_type=ConfigValueType.INT, category=ConfigCategory.GENERAL,
                       description="Maximum concurrent scans", validation_rules={"min": 1, "max": 50}),

            # -- Engine --
            ConfigEntry(key="engine.default_timeout", value=300.0, default_value=300.0,
                       value_type=ConfigValueType.FLOAT, category=ConfigCategory.ENGINE,
                       description="Default engine timeout in seconds", validation_rules={"min": 10, "max": 3600}),
            ConfigEntry(key="engine.max_retries", value=2, default_value=2,
                       value_type=ConfigValueType.INT, category=ConfigCategory.ENGINE,
                       description="Maximum engine retries", validation_rules={"min": 0, "max": 10}),
            ConfigEntry(key="engine.health_check_interval", value=60.0, default_value=60.0,
                       value_type=ConfigValueType.FLOAT, category=ConfigCategory.ENGINE,
                       description="Engine health check interval in seconds", validation_rules={"min": 10, "max": 3600}),
            ConfigEntry(key="engine.auto_update", value=False, default_value=False,
                       value_type=ConfigValueType.BOOL, category=ConfigCategory.ENGINE,
                       description="Automatically update engines"),

            # -- Worker --
            ConfigEntry(key="worker.max_workers", value=8, default_value=8,
                       value_type=ConfigValueType.INT, category=ConfigCategory.WORKER,
                       description="Maximum worker pool size", validation_rules={"min": 1, "max": 256}),
            ConfigEntry(key="worker.http_workers", value=8, default_value=8,
                       value_type=ConfigValueType.INT, category=ConfigCategory.WORKER,
                       description="HTTP worker count", validation_rules={"min": 1, "max": 128}),
            ConfigEntry(key="worker.dns_workers", value=12, default_value=12,
                       value_type=ConfigValueType.INT, category=ConfigCategory.WORKER,
                       description="DNS worker count", validation_rules={"min": 1, "max": 128}),
            ConfigEntry(key="worker.db_workers", value=2, default_value=2,
                       value_type=ConfigValueType.INT, category=ConfigCategory.WORKER,
                       description="Database worker count", validation_rules={"min": 1, "max": 32}),
            ConfigEntry(key="worker.task_timeout", value=300.0, default_value=300.0,
                       value_type=ConfigValueType.FLOAT, category=ConfigCategory.WORKER,
                       description="Default task timeout", validation_rules={"min": 10, "max": 3600}),
            ConfigEntry(key="worker.shutdown_timeout", value=30.0, default_value=30.0,
                       value_type=ConfigValueType.FLOAT, category=ConfigCategory.WORKER,
                       description="Worker shutdown timeout", validation_rules={"min": 5, "max": 300}),

            # -- Scheduler --
            ConfigEntry(key="scheduler.max_concurrent_tasks", value=0, default_value=0,
                       value_type=ConfigValueType.INT, category=ConfigCategory.SCHEDULER,
                       description="Max concurrent tasks (0=unlimited)", validation_rules={"min": 0, "max": 1000}),
            ConfigEntry(key="scheduler.max_retries", value=3, default_value=3,
                       value_type=ConfigValueType.INT, category=ConfigCategory.SCHEDULER,
                       description="Max retry attempts", validation_rules={"min": 0, "max": 20}),
            ConfigEntry(key="scheduler.retry_base_delay", value=1.0, default_value=1.0,
                       value_type=ConfigValueType.FLOAT, category=ConfigCategory.SCHEDULER,
                       description="Base retry delay in seconds", validation_rules={"min": 0.1, "max": 60}),
            ConfigEntry(key="scheduler.retry_cap_delay", value=60.0, default_value=60.0,
                       value_type=ConfigValueType.FLOAT, category=ConfigCategory.SCHEDULER,
                       description="Max retry delay in seconds", validation_rules={"min": 1, "max": 600}),
            ConfigEntry(key="scheduler.default_timeout", value=300.0, default_value=300.0,
                       value_type=ConfigValueType.FLOAT, category=ConfigCategory.SCHEDULER,
                       description="Default task timeout", validation_rules={"min": 10, "max": 3600}),

            # -- Workflow --
            ConfigEntry(key="workflow.max_concurrent", value=4, default_value=4,
                       value_type=ConfigValueType.INT, category=ConfigCategory.WORKFLOW,
                       description="Max concurrent workflow nodes", validation_rules={"min": 1, "max": 64}),
            ConfigEntry(key="workflow.execution_profile", value="default", default_value="default",
                       value_type=ConfigValueType.ENUM, category=ConfigCategory.WORKFLOW,
                       description="Execution profile", validation_rules={"allowed": ["quick", "default", "deep", "custom"]}),
            ConfigEntry(key="workflow.scan_depth", value="standard", default_value="standard",
                       value_type=ConfigValueType.ENUM, category=ConfigCategory.WORKFLOW,
                       description="Scan depth", validation_rules={"allowed": ["quick", "standard", "deep", "comprehensive"]}),
            ConfigEntry(key="workflow.aggressiveness", value="normal", default_value="normal",
                       value_type=ConfigValueType.ENUM, category=ConfigCategory.WORKFLOW,
                       description="Scan aggressiveness", validation_rules={"allowed": ["passive", "normal", "aggressive"]}),
            ConfigEntry(key="workflow.enabled_stages", value=[], default_value=[],
                       value_type=ConfigValueType.LIST, category=ConfigCategory.WORKFLOW,
                       description="Enabled workflow stages (empty=all)"),

            # -- Database --
            ConfigEntry(key="database.connection_pool_size", value=5, default_value=5,
                       value_type=ConfigValueType.INT, category=ConfigCategory.DATABASE,
                       description="Database connection pool size", validation_rules={"min": 1, "max": 50}),
            ConfigEntry(key="database.backup_enabled", value=True, default_value=True,
                       value_type=ConfigValueType.BOOL, category=ConfigCategory.DATABASE,
                       description="Enable automatic backups"),
            ConfigEntry(key="database.backup_interval_hours", value=24, default_value=24,
                       value_type=ConfigValueType.INT, category=ConfigCategory.DATABASE,
                       description="Backup interval in hours", validation_rules={"min": 1, "max": 168}),
            ConfigEntry(key="database.cleanup_days", value=30, default_value=30,
                       value_type=ConfigValueType.INT, category=ConfigCategory.DATABASE,
                       description="Days to keep old data", validation_rules={"min": 1, "max": 365}),
            ConfigEntry(key="database.vacuum_on_startup", value=False, default_value=False,
                       value_type=ConfigValueType.BOOL, category=ConfigCategory.DATABASE,
                       description="Vacuum database on startup"),

            # -- Logging --
            ConfigEntry(key="logging.level", value="INFO", default_value="INFO",
                       value_type=ConfigValueType.ENUM, category=ConfigCategory.LOGGING,
                       description="Log level", validation_rules={"allowed": ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]}),
            ConfigEntry(key="logging.file_path", value="", default_value="",
                       value_type=ConfigValueType.PATH, category=ConfigCategory.LOGGING,
                       description="Log file path (empty=stdout)"),
            ConfigEntry(key="logging.max_file_size_mb", value=50, default_value=50,
                       value_type=ConfigValueType.INT, category=ConfigCategory.LOGGING,
                       description="Max log file size in MB", validation_rules={"min": 1, "max": 1000}),
            ConfigEntry(key="logging.retention_days", value=30, default_value=30,
                       value_type=ConfigValueType.INT, category=ConfigCategory.LOGGING,
                       description="Log retention days", validation_rules={"min": 1, "max": 365}),
            ConfigEntry(key="logging.rotation", value=True, default_value=True,
                       value_type=ConfigValueType.BOOL, category=ConfigCategory.LOGGING,
                       description="Enable log rotation"),

            # -- Performance --
            ConfigEntry(key="performance.cpu_limit_percent", value=80, default_value=80,
                       value_type=ConfigValueType.INT, category=ConfigCategory.PERFORMANCE,
                       description="CPU usage limit percent", validation_rules={"min": 10, "max": 100}),
            ConfigEntry(key="performance.memory_limit_mb", value=4096, default_value=4096,
                       value_type=ConfigValueType.INT, category=ConfigCategory.PERFORMANCE,
                       description="Memory limit in MB", validation_rules={"min": 256, "max": 65536}),
            ConfigEntry(key="performance.disk_limit_percent", value=90, default_value=90,
                       value_type=ConfigValueType.INT, category=ConfigCategory.PERFORMANCE,
                       description="Disk usage limit percent", validation_rules={"min": 50, "max": 99}),
            ConfigEntry(key="performance.throttle_updates", value=True, default_value=True,
                       value_type=ConfigValueType.BOOL, category=ConfigCategory.PERFORMANCE,
                       description="Throttle GUI updates"),

            # -- Security --
            ConfigEntry(key="security.auth_enabled", value=True, default_value=True,
                       value_type=ConfigValueType.BOOL, category=ConfigCategory.SECURITY,
                       description="Enable authentication"),
            ConfigEntry(key="security.session_timeout_minutes", value=60, default_value=60,
                       value_type=ConfigValueType.INT, category=ConfigCategory.SECURITY,
                       description="Session timeout in minutes", validation_rules={"min": 5, "max": 1440}),
            ConfigEntry(key="security.api_rate_limit", value=100, default_value=100,
                       value_type=ConfigValueType.INT, category=ConfigCategory.SECURITY,
                       description="API rate limit per minute", validation_rules={"min": 10, "max": 10000}),
            ConfigEntry(key="security.secrets_encrypted", value=True, default_value=True,
                       value_type=ConfigValueType.BOOL, category=ConfigCategory.SECURITY,
                       description="Encrypt secrets at rest"),

            # -- Backup --
            ConfigEntry(key="backup.auto_backup", value=True, default_value=True,
                       value_type=ConfigValueType.BOOL, category=ConfigCategory.BACKUP,
                       description="Enable automatic backups"),
            ConfigEntry(key="backup.backup_path", value="", default_value="",
                       value_type=ConfigValueType.PATH, category=ConfigCategory.BACKUP,
                       description="Backup storage path"),
            ConfigEntry(key="backup.max_backups", value=10, default_value=10,
                       value_type=ConfigValueType.INT, category=ConfigCategory.BACKUP,
                       description="Maximum backup count", validation_rules={"min": 1, "max": 100}),
        ]

    # -- get / set -----------------------------------------------------------

    def get(self, key: str, default: Any = None) -> Any:
        """Get a configuration value.

        Precedence: environment variable > file-based config > default value.
        Environment variable overrides are applied during initialization and
        stored in the entry value, so this method returns the effective value.
        """
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None:
                return entry.value
        return default

    def set(self, key: str, value: Any, modified_by: str = "system") -> Tuple[bool, str]:
        """Set a configuration value. Returns (ok, error_message)."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return False, f"unknown configuration key: {key}"
            if entry.read_only:
                return False, f"configuration key is read-only: {key}"

            old_value = entry.value
            entry.value = value
            entry.last_modified = time.monotonic()
            entry.modified_by = modified_by

            # validate
            ok, err = entry.validate()
            if not ok:
                entry.value = old_value  # revert
                return False, err

            # log change
            self._change_log.append({
                "key": key,
                "old_value": old_value,
                "new_value": value,
                "timestamp": time.monotonic(),
                "modified_by": modified_by,
            })
            if len(self._change_log) > self._max_change_log:
                self._change_log = self._change_log[-self._max_change_log:]

            # notify listeners
            self._notify_change(key, old_value, value)

        # persist
        if self.storage_path:
            self._save_to_file(self.storage_path)

        return True, ""

    def get_env_var_name(self, key: str) -> Optional[str]:
        """Return the environment variable name for a config key, or None if key unknown."""
        entry = self._entries.get(key)
        if entry is not None:
            if entry.env_var is None:
                key_parts = key.replace(".", "_").replace("-", "_").upper()
                entry.env_var = "ENUMERATOR_" + key_parts
            return entry.env_var
        return None

    def get_entry(self, key: str) -> Optional[ConfigEntry]:
        with self._lock:
            return self._entries.get(key)

    def get_all(self, category: Optional[ConfigCategory] = None,
                mask_sensitive: bool = True) -> List[dict]:
        """Get all configuration entries, optionally filtered by category."""
        with self._lock:
            entries = list(self._entries.values())
            if category is not None:
                entries = [e for e in entries if e.category == category]
            return [e.to_dict(mask_sensitive=mask_sensitive) for e in entries]

    def get_by_category(self, category: ConfigCategory) -> Dict[str, Any]:
        """Get configuration as a dict for a category."""
        with self._lock:
            result = {}
            for e in self._entries.values():
                if e.category == category:
                    result[e.key] = e.value
            return result

    # -- listeners -----------------------------------------------------------

    def on_change(self, key: str, callback: Callable[[str, Any, Any], None]) -> None:
        """Register a listener for a specific key."""
        with self._lock:
            self._listeners.setdefault(key, []).append(callback)

    def on_any_change(self, callback: Callable[[str, Any, Any], None]) -> None:
        """Register a global change listener."""
        with self._lock:
            self._global_listeners.append(callback)

    def _notify_change(self, key: str, old_value: Any, new_value: Any) -> None:
        listeners = self._listeners.get(key, [])
        all_listeners = self._global_listeners + listeners
        for cb in all_listeners:
            try:
                cb(key, old_value, new_value)
            except Exception as exc:  # noqa: BLE001
                logger.error("config change listener failed for %s: %s", key, exc)

    # -- persistence ---------------------------------------------------------

    def _save_to_file(self, path: str) -> None:
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            data = {}
            with self._lock:
                for key, entry in self._entries.items():
                    data[key] = entry.value
            with open(path, "w") as f:
                json.dump(data, f, indent=2, default=str)
        except Exception as exc:  # noqa: BLE001
            logger.error("failed to save config to %s: %s", path, exc)

    def _load_from_file(self, path: str) -> None:
        try:
            with open(path, "r") as f:
                data = json.load(f)
            with self._lock:
                for key, value in data.items():
                    if key in self._entries:
                        self._entries[key].value = value
        except Exception as exc:  # noqa: BLE001
            logger.error("failed to load config from %s: %s", path, exc)

    def _apply_env_overrides(self) -> None:
        """Apply environment variable overrides to configuration entries.

        Environment variables take precedence over file-based and default values.
        The mapping converts config keys to env var names by:
        - Uppercasing the key segments separated by dots/dashes
        - Prefixing with "ENUMERATOR_"
        - Replacing dots/dashes with underscores

        Example: config key 'general.log_level' maps to env var 'ENUMERATOR_GENERAL_LOG_LEVEL'
        Example: config key 'scheduler.max_retries' maps to env var 'ENUMERATOR_SCHEDULER_MAX_RETRIES'

        Values are type-converted to match the entry's value_type.
        """
        import os

        with self._lock:
            for entry in self._entries.values():
                if entry.env_var is None:
                    # Auto-compute env var name from key
                    key_parts = entry.key.replace(".", "_").replace("-", "_").upper()
                    entry.env_var = "ENUMERATOR_" + key_parts

                env_val = os.environ.get(entry.env_var)
                if env_val is not None:
                    # Type-convert the env value
                    try:
                        converted = self._convert_env_value(env_val, entry.value_type)
                        if converted is not None:
                            entry.value = converted
                            entry.last_modified = time.monotonic()
                            entry.modified_by = f"env:{entry.env_var}"
                            self._change_log.append({
                                "key": entry.key,
                                "old_value": None,
                                "new_value": converted,
                                "timestamp": time.monotonic(),
                                "modified_by": f"env:{entry.env_var}",
                            })
                            if len(self._change_log) > self._max_change_log:
                                self._change_log = self._change_log[-self._max_change_log:]
                    except Exception as exc:
                        logger.warning(
                            "failed to apply env override %s for %s: %s",
                            entry.env_var,
                            entry.key,
                            exc,
                        )

    def _convert_env_value(self, value: str, value_type: ConfigValueType) -> Any:
        """Convert a string env value to the appropriate Python type."""
        if value_type == ConfigValueType.BOOL:
            lower = value.strip().lower()
            if lower in ("true", "1", "yes", "on"):
                return True
            if lower in ("false", "0", "no", "off"):
                return False
            return None
        if value_type == ConfigValueType.INT:
            return int(value)
        if value_type == ConfigValueType.FLOAT:
            return float(value)
        if value_type == ConfigValueType.LIST:
            import json as _json
            return _json.loads(value)
        if value_type == ConfigValueType.DICT:
            import json as _json
            return _json.loads(value)
        if value_type == ConfigValueType.ENUM:
            return value
        if value_type == ConfigValueType.PATH:
            return value
        # STRING or default
        return value

    def export_env_var_mapping(self) -> Dict[str, str]:
        """Export the mapping of config keys to environment variable names.

        Returns a dict mapping config key -> env var name, for all entries.
        """
        with self._lock:
            result = {}
            for entry in self._entries.values():
                if entry.env_var is None:
                    key_parts = entry.key.replace(".", "_").replace("-", "_").upper()
                    entry.env_var = "ENUMERATOR_" + key_parts
                result[entry.key] = entry.env_var
            return result

    def export_config(self) -> Dict[str, Any]:
        """Export full configuration as dict."""
        with self._lock:
            return {key: entry.value for key, entry in self._entries.items()}

    def import_config(self, data: Dict[str, Any], modified_by: str = "import") -> List[str]:
        """Import configuration from dict. Returns list of errors."""
        errors = []
        for key, value in data.items():
            ok, err = self.set(key, value, modified_by=modified_by)
            if not ok:
                errors.append(f"{key}: {err}")
        return errors

    # -- change log ----------------------------------------------------------

    def get_change_log(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._change_log[-limit:])

    # -- health monitoring ---------------------------------------------------

    def get_health(self) -> Dict[str, Any]:
        """Get system health status."""
        import psutil
        health = {
            "timestamp": time.monotonic(),
            "cpu_percent": psutil.cpu_percent(interval=0.1),
            "memory_percent": psutil.virtual_memory().percent,
            "memory_available_mb": psutil.virtual_memory().available / (1024 * 1024),
            "disk_percent": psutil.disk_usage("/").percent if os.path.exists("/") else 0,
            "config_entries": len(self._entries),
            "change_log_size": len(self._change_log),
        }
        # check limits
        cpu_limit = self.get("performance.cpu_limit_percent", 80)
        mem_limit = self.get("performance.memory_limit_mb", 4096)
        disk_limit = self.get("performance.disk_limit_percent", 90)
        health["cpu_ok"] = health["cpu_percent"] <= cpu_limit
        health["memory_ok"] = health["memory_available_mb"] >= (mem_limit * 0.1)
        health["disk_ok"] = health["disk_percent"] <= disk_limit
        health["overall_ok"] = health["cpu_ok"] and health["memory_ok"] and health["disk_ok"]
        return health

    # -- backup / recovery ---------------------------------------------------

    def backup_config(self, backup_path: str) -> bool:
        """Backup configuration to a file."""
        try:
            os.makedirs(os.path.dirname(backup_path) or ".", exist_ok=True)
            data = self.export_config()
            with open(backup_path, "w") as f:
                json.dump(data, f, indent=2, default=str)
            logger.info("config backed up to %s", backup_path)
            return True
        except Exception as exc:  # noqa: BLE001
            logger.error("config backup failed: %s", exc)
            return False

    def restore_config(self, backup_path: str) -> List[str]:
        """Restore configuration from a backup file."""
        try:
            with open(backup_path, "r") as f:
                data = json.load(f)
            errors = self.import_config(data, modified_by="restore")
            logger.info("config restored from %s (%d errors)", backup_path, len(errors))
            return errors
        except Exception as exc:  # noqa: BLE001
            logger.error("config restore failed: %s", exc)
            return [str(exc)]

    # -- component status ----------------------------------------------------

    def get_component_status(self) -> Dict[str, Any]:
        """Get status of all platform components."""
        return {
            "configuration": {
                "entries": len(self._entries),
                "categories": [c.value for c in ConfigCategory],
                "change_log_size": len(self._change_log),
            },
            "health": self.get_health(),
            "timestamp": time.monotonic(),
        }

    # -- context manager -----------------------------------------------------

    def __enter__(self) -> "ConfigurationManager":
        return self

    def __exit__(self, *exc) -> None:
        if self.storage_path:
            self._save_to_file(self.storage_path)


# ---------------------------------------------------------------------------
# Settings registry (convenience wrapper)
# ---------------------------------------------------------------------------

class SettingsRegistry:
    """High-level settings registry for GUI integration."""

    def __init__(self, config_manager: ConfigurationManager):
        self.config = config_manager

    def get_engine_settings(self) -> List[Dict[str, Any]]:
        return self.config.get_all(category=ConfigCategory.ENGINE)

    def get_worker_settings(self) -> List[Dict[str, Any]]:
        return self.config.get_all(category=ConfigCategory.WORKER)

    def get_scheduler_settings(self) -> List[Dict[str, Any]]:
        return self.config.get_all(category=ConfigCategory.SCHEDULER)

    def get_workflow_settings(self) -> List[Dict[str, Any]]:
        return self.config.get_all(category=ConfigCategory.WORKFLOW)

    def get_database_settings(self) -> List[Dict[str, Any]]:
        return self.config.get_all(category=ConfigCategory.DATABASE)

    def get_logging_settings(self) -> List[Dict[str, Any]]:
        return self.config.get_all(category=ConfigCategory.LOGGING)

    def get_performance_settings(self) -> List[Dict[str, Any]]:
        return self.config.get_all(category=ConfigCategory.PERFORMANCE)

    def get_security_settings(self) -> List[Dict[str, Any]]:
        return self.config.get_all(category=ConfigCategory.SECURITY, mask_sensitive=True)

    def get_backup_settings(self) -> List[Dict[str, Any]]:
        return self.config.get_all(category=ConfigCategory.BACKUP)

    def get_general_settings(self) -> List[Dict[str, Any]]:
        return self.config.get_all(category=ConfigCategory.GENERAL)

    def update_setting(self, key: str, value: Any, modified_by: str = "admin") -> Tuple[bool, str]:
        return self.config.set(key, value, modified_by=modified_by)

    def get_health(self) -> Dict[str, Any]:
        return self.config.get_health()

    def get_component_status(self) -> Dict[str, Any]:
        return self.config.get_component_status()


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_config_manager(storage_path: Optional[str] = None) -> ConfigurationManager:
    return ConfigurationManager(storage_path=storage_path)


def create_settings_registry(config_manager: Optional[ConfigurationManager] = None) -> SettingsRegistry:
    if config_manager is None:
        config_manager = create_config_manager()
    return SettingsRegistry(config_manager)


__all__ = [
    "ConfigCategory",
    "ConfigValueType",
    "ConfigEntry",
    "ConfigurationManager",
    "SettingsRegistry",
    "create_config_manager",
    "create_settings_registry",
]
