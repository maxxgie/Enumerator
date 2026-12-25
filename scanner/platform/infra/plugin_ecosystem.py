"""Plugin Ecosystem, Extensibility, and Developer Platform.

Provides a modular extensibility framework for Enumerator. New capabilities
can be added as plugins without modifying core platform code.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import logging
import os
import shutil
import threading
import time
import uuid
import yaml
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.plugin_ecosystem")


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class PluginType(str, Enum):
    ENGINE = "engine"
    INTELLIGENCE = "intelligence"
    PARSER = "parser"
    WORKFLOW = "workflow"
    INTEGRATION = "integration"
    REPORT = "report"
    VISUALIZATION = "visualization"


class PluginStatus(str, Enum):
    INSTALLED = "installed"
    ENABLED = "enabled"
    DISABLED = "disabled"
    ERROR = "error"
    UNINSTALLED = "uninstalled"


class PluginPermission(str, Enum):
    DATABASE_READ = "database_read"
    DATABASE_WRITE = "database_write"
    NETWORK_ACCESS = "network_access"
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    SUBPROCESS_EXEC = "subprocess_exec"
    EVENT_PUBLISH = "event_publish"
    EVENT_SUBSCRIBE = "event_subscribe"
    WORKFLOW_REGISTER = "workflow_register"
    CONFIG_READ = "config_read"
    CONFIG_WRITE = "config_write"
    WORKER_SUBMIT = "worker_submit"


# ---------------------------------------------------------------------------
# Plugin manifest
# ---------------------------------------------------------------------------

@dataclass
class PluginManifest:
    """Plugin manifest declaration."""

    plugin_id: str = ""
    name: str = ""
    version: str = "1.0.0"
    author: str = ""
    description: str = ""
    plugin_type: PluginType = PluginType.ENGINE
    dependencies: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)
    required_permissions: List[PluginPermission] = field(default_factory=list)
    min_platform_version: str = "1.0.0"
    entry_point: str = "plugin.py"
    config_schema: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PluginManifest":
        manifest = cls()
        manifest.plugin_id = data.get("id", data.get("plugin_id", ""))
        manifest.name = data.get("name", "")
        manifest.version = data.get("version", "1.0.0")
        manifest.author = data.get("author", "")
        manifest.description = data.get("description", "")
        pt = data.get("type", data.get("plugin_type", "engine"))
        try:
            manifest.plugin_type = PluginType(pt)
        except ValueError:
            manifest.plugin_type = PluginType.ENGINE
        manifest.dependencies = data.get("dependencies", data.get("requires", []))
        manifest.capabilities = data.get("capabilities", [])
        perms = data.get("required_permissions", data.get("permissions", []))
        manifest.required_permissions = []
        for p in perms:
            try:
                manifest.required_permissions.append(PluginPermission(p))
            except ValueError:
                pass
        manifest.min_platform_version = data.get("min_platform_version", "1.0.0")
        manifest.entry_point = data.get("entry_point", "plugin.py")
        manifest.config_schema = data.get("config_schema", data.get("configuration", {}))
        manifest.tags = data.get("tags", [])
        return manifest

    @classmethod
    def from_yaml_file(cls, path: str) -> "PluginManifest":
        with open(path, "r") as f:
            data = yaml.safe_load(f) or {}
        return cls.from_dict(data)

    @classmethod
    def from_json_file(cls, path: str) -> "PluginManifest":
        with open(path, "r") as f:
            data = json.load(f)
        return cls.from_dict(data)

    def to_dict(self) -> dict:
        return {
            "plugin_id": self.plugin_id,
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "plugin_type": self.plugin_type.value,
            "dependencies": list(self.dependencies),
            "capabilities": list(self.capabilities),
            "required_permissions": [p.value for p in self.required_permissions],
            "min_platform_version": self.min_platform_version,
            "entry_point": self.entry_point,
            "config_schema": dict(self.config_schema),
            "tags": list(self.tags),
        }

    def validate(self) -> Tuple[bool, str]:
        if not self.plugin_id:
            return False, "plugin_id is required"
        if not self.name:
            return False, "name is required"
        if not self.version:
            return False, "version is required"
        # validate version format (semver-ish)
        parts = self.version.split(".")
        if len(parts) < 2:
            return False, "version must be at least X.Y"
        return True, ""


# ---------------------------------------------------------------------------
# Plugin instance
# ---------------------------------------------------------------------------

@dataclass
class PluginInstance:
    """A loaded plugin instance."""

    manifest: PluginManifest
    status: PluginStatus = PluginStatus.INSTALLED
    granted_permissions: Set[PluginPermission] = field(default_factory=set)
    config: Dict[str, Any] = field(default_factory=dict)
    module: Any = None
    instance: Any = None
    install_path: str = ""
    installed_at: float = field(default_factory=time.monotonic)
    enabled_at: Optional[float] = None
    disabled_at: Optional[float] = None
    error_message: str = ""
    execution_count: int = 0
    failure_count: int = 0
    total_execution_time: float = 0.0
    last_executed: Optional[float] = None

    @property
    def plugin_id(self) -> str:
        return self.manifest.plugin_id

    def to_dict(self) -> dict:
        return {
            "manifest": self.manifest.to_dict(),
            "status": self.status.value,
            "granted_permissions": [p.value for p in self.granted_permissions],
            "config": self.config,
            "install_path": self.install_path,
            "installed_at": self.installed_at,
            "enabled_at": self.enabled_at,
            "disabled_at": self.disabled_at,
            "error_message": self.error_message,
            "execution_count": self.execution_count,
            "failure_count": self.failure_count,
            "avg_execution_time": (
                self.total_execution_time / self.execution_count
                if self.execution_count > 0 else 0.0
            ),
            "last_executed": self.last_executed,
        }

    def has_permission(self, perm: PluginPermission) -> bool:
        return perm in self.granted_permissions

    def record_execution(self, duration: float, success: bool) -> None:
        self.execution_count += 1
        self.total_execution_time += duration
        self.last_executed = time.monotonic()
        if not success:
            self.failure_count += 1


# ---------------------------------------------------------------------------
# Plugin base class (Developer SDK)
# ---------------------------------------------------------------------------

class PluginBase:
    """Base class for all plugins. Developers extend this."""

    def __init__(self, manifest: PluginManifest, context: "PluginContext"):
        self.manifest = manifest
        self.context = context
        self.config = {}

    def on_install(self) -> bool:
        """Called when plugin is installed. Return True on success."""
        return True

    def on_enable(self) -> bool:
        """Called when plugin is enabled. Return True on success."""
        return True

    def on_disable(self) -> bool:
        """Called when plugin is disabled. Return True on success."""
        return True

    def on_uninstall(self) -> bool:
        """Called when plugin is uninstalled. Return True on success."""
        return True

    def on_config_change(self, key: str, old_value: Any, new_value: Any) -> None:
        """Called when plugin config changes."""
        pass

    def get_info(self) -> Dict[str, Any]:
        return {
            "plugin_id": self.manifest.plugin_id,
            "name": self.manifest.name,
            "version": self.manifest.version,
            "type": self.manifest.plugin_type.value,
        }


class PluginContext:
    """Context provided to plugins. Acts as the Developer SDK API."""

    def __init__(self, plugin_id: str, permissions: Set[PluginPermission],
                 config_manager: Any = None, event_bus: Any = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.plugin_id = plugin_id
        self.permissions = permissions
        self._config_manager = config_manager
        self._event_bus = event_bus
        self._secret_manager = secret_manager
        self._audit_logger = audit_logger

    def has_permission(self, perm: PluginPermission) -> bool:
        return perm in self.permissions

    def require_permission(self, perm: PluginPermission) -> None:
        if perm not in self.permissions:
            raise PermissionError(f"Plugin {self.plugin_id} lacks permission: {perm.value}")

    # -- config --
    def get_config(self, key: str, default: Any = None) -> Any:
        self.require_permission(PluginPermission.CONFIG_READ)
        if self._config_manager:
            return self._config_manager.get(f"plugin.{self.plugin_id}.{key}", default)
        return default

    def set_config(self, key: str, value: Any) -> bool:
        self.require_permission(PluginPermission.CONFIG_WRITE)
        if self._config_manager:
            ok, _ = self._config_manager.set(f"plugin.{self.plugin_id}.{key}", value)
            return ok
        return False

    # -- events --
    def publish_event(self, event_type: str, data: Dict[str, Any]) -> None:
        self.require_permission(PluginPermission.EVENT_PUBLISH)
        if self._event_bus:
            self._event_bus.publish(event_type, data, source=self.plugin_id)

    def subscribe_event(self, event_type: str, handler: Callable) -> None:
        self.require_permission(PluginPermission.EVENT_SUBSCRIBE)
        if self._event_bus:
            self._event_bus.subscribe(event_type, handler)

    # -- secrets --
    def get_secret(self, name: str) -> Optional[str]:
        if self._secret_manager:
            return self._secret_manager.retrieve(f"{self.plugin_id}:{name}")
        return None

    def set_secret(self, name: str, value: str) -> bool:
        if self._secret_manager:
            return self._secret_manager.store(f"{self.plugin_id}:{name}", value)
        return False

    # -- audit --
    def audit(self, action: str, resource: str = "", details: Optional[Dict[str, Any]] = None) -> None:
        if self._audit_logger:
            self._audit_logger.log(action, actor=f"plugin:{self.plugin_id}", resource=resource, details=details)

    # -- database (stub) --
    def db_query(self, query: str) -> Any:
        self.require_permission(PluginPermission.DATABASE_READ)
        # In production, this would execute against the database
        return None

    def db_insert(self, table: str, data: Dict[str, Any]) -> bool:
        self.require_permission(PluginPermission.DATABASE_WRITE)
        return True

    # -- worker submit (stub) --
    def submit_task(self, task_data: Dict[str, Any]) -> str:
        self.require_permission(PluginPermission.WORKER_SUBMIT)
        return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Plugin loader
# ---------------------------------------------------------------------------

class PluginLoader:
    """Loads plugin modules from disk."""

    def __init__(self, plugin_dirs: Optional[List[str]] = None):
        self.plugin_dirs = plugin_dirs or []
        self._lock = threading.RLock()

    def discover_plugins(self) -> List[str]:
        """Discover plugin directories containing a manifest."""
        found = []
        for plugin_dir in self.plugin_dirs:
            if not os.path.isdir(plugin_dir):
                continue
            for entry in os.listdir(plugin_dir):
                path = os.path.join(plugin_dir, entry)
                if not os.path.isdir(path):
                    continue
                manifest_path = self._find_manifest(path)
                if manifest_path:
                    found.append(path)
        return found

    def _find_manifest(self, plugin_path: str) -> Optional[str]:
        for name in ("manifest.yaml", "manifest.yml", "manifest.json"):
            path = os.path.join(plugin_path, name)
            if os.path.exists(path):
                return path
        return None

    def load_manifest(self, plugin_path: str) -> Optional[PluginManifest]:
        manifest_path = self._find_manifest(plugin_path)
        if not manifest_path:
            return None
        try:
            if manifest_path.endswith(".json"):
                return PluginManifest.from_json_file(manifest_path)
            else:
                return PluginManifest.from_yaml_file(manifest_path)
        except Exception as exc:  # noqa: BLE001
            logger.error("failed to load manifest from %s: %s", manifest_path, exc)
            return None

    def load_module(self, plugin_path: str, entry_point: str = "plugin.py") -> Any:
        """Load the plugin's Python module."""
        module_path = os.path.join(plugin_path, entry_point)
        if not os.path.exists(module_path):
            return None
        try:
            spec = importlib.util.spec_from_file_location(
                f"plugin_{os.path.basename(plugin_path)}", module_path
            )
            if spec is None or spec.loader is None:
                return None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        except Exception as exc:  # noqa: BLE001
            logger.error("failed to load module from %s: %s", module_path, exc)
            return None


# ---------------------------------------------------------------------------
# Plugin manager
# ---------------------------------------------------------------------------

class PluginManager:
    """Central plugin management system."""

    def __init__(self, plugin_dirs: Optional[List[str]] = None,
                 config_manager: Any = None, event_bus: Any = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.plugin_dirs = plugin_dirs or []
        self._config_manager = config_manager
        self._event_bus = event_bus
        self._secret_manager = secret_manager
        self._audit_logger = audit_logger
        self._plugins: Dict[str, PluginInstance] = {}
        self._lock = threading.RLock()
        self._loader = PluginLoader(plugin_dirs=self.plugin_dirs)
        self._permission_grants: Dict[str, Set[PluginPermission]] = {}

    # -- discovery & installation --

    def discover(self) -> List[str]:
        """Discover available plugins. Returns list of plugin IDs."""
        paths = self._loader.discover_plugins()
        discovered = []
        for path in paths:
            manifest = self._loader.load_manifest(path)
            if manifest:
                ok, err = manifest.validate()
                if ok:
                    discovered.append(manifest.plugin_id)
                    logger.info("discovered plugin: %s at %s", manifest.plugin_id, path)
                else:
                    logger.warning("invalid manifest at %s: %s", path, err)
        return discovered

    def install(self, plugin_path: str,
                grant_permissions: Optional[List[PluginPermission]] = None) -> Tuple[bool, str]:
        """Install a plugin from a directory. Returns (ok, error)."""
        manifest = self._loader.load_manifest(plugin_path)
        if manifest is None:
            return False, "no valid manifest found"
        ok, err = manifest.validate()
        if not ok:
            return False, err

        plugin_id = manifest.plugin_id
        with self._lock:
            if plugin_id in self._plugins:
                return False, f"plugin {plugin_id} already installed"

        # check dependencies
        dep_errors = self._check_dependencies(manifest)
        if dep_errors:
            return False, f"missing dependencies: {', '.join(dep_errors)}"

        # grant permissions
        granted = set(grant_permissions or manifest.required_permissions)

        # create instance
        instance = PluginInstance(
            manifest=manifest,
            status=PluginStatus.INSTALLED,
            granted_permissions=granted,
            install_path=plugin_path,
        )

        # load module
        module = self._loader.load_module(plugin_path, manifest.entry_point)
        if module is None and os.path.exists(os.path.join(plugin_path, manifest.entry_point)):
            instance.status = PluginStatus.ERROR
            instance.error_message = "failed to load module"
            with self._lock:
                self._plugins[plugin_id] = instance
            return False, "failed to load plugin module"

        instance.module = module

        # call on_install
        if module and hasattr(module, "Plugin"):
            try:
                ctx = PluginContext(
                    plugin_id=plugin_id,
                    permissions=granted,
                    config_manager=self._config_manager,
                    event_bus=self._event_bus,
                    secret_manager=self._secret_manager,
                    audit_logger=self._audit_logger,
                )
                plugin_class = module.Plugin
                plugin_obj = plugin_class(manifest, ctx)
                if not plugin_obj.on_install():
                    instance.status = PluginStatus.ERROR
                    instance.error_message = "on_install returned False"
                    with self._lock:
                        self._plugins[plugin_id] = instance
                    return False, "plugin installation hook failed"
                instance.instance = plugin_obj
                instance.config = ctx.config if hasattr(ctx, "config") else {}
            except Exception as exc:  # noqa: BLE001
                instance.status = PluginStatus.ERROR
                instance.error_message = str(exc)
                with self._lock:
                    self._plugins[plugin_id] = instance
                return False, f"installation failed: {exc}"

        with self._lock:
            self._plugins[plugin_id] = instance

        if self._audit_logger:
            self._audit_logger.log("plugin_installed", resource=plugin_id,
                                   details={"version": manifest.version, "type": manifest.plugin_type.value})

        logger.info("plugin installed: %s v%s", plugin_id, manifest.version)
        return True, ""

    def _check_dependencies(self, manifest: PluginManifest) -> List[str]:
        missing = []
        for dep in manifest.dependencies:
            # check if it's a platform capability or another plugin
            if dep not in self._plugins and dep not in ("worker_system", "database", "event_bus", "config"):
                # could be a plugin dependency
                missing.append(dep)
        return missing

    # -- lifecycle --

    def enable(self, plugin_id: str) -> Tuple[bool, str]:
        with self._lock:
            instance = self._plugins.get(plugin_id)
        if instance is None:
            return False, f"plugin {plugin_id} not installed"
        if instance.status == PluginStatus.ENABLED:
            return True, "already enabled"
        if instance.status == PluginStatus.ERROR:
            return False, f"plugin in error state: {instance.error_message}"

        # call on_enable
        if instance.instance and hasattr(instance.instance, "on_enable"):
            try:
                if not instance.instance.on_enable():
                    instance.status = PluginStatus.ERROR
                    instance.error_message = "on_enable returned False"
                    return False, "enable hook failed"
            except Exception as exc:  # noqa: BLE001
                instance.status = PluginStatus.ERROR
                instance.error_message = str(exc)
                return False, f"enable failed: {exc}"

        instance.status = PluginStatus.ENABLED
        instance.enabled_at = time.monotonic()
        instance.disabled_at = None

        if self._audit_logger:
            self._audit_logger.log("plugin_enabled", resource=plugin_id)

        logger.info("plugin enabled: %s", plugin_id)
        return True, ""

    def disable(self, plugin_id: str) -> Tuple[bool, str]:
        with self._lock:
            instance = self._plugins.get(plugin_id)
        if instance is None:
            return False, f"plugin {plugin_id} not installed"
        if instance.status != PluginStatus.ENABLED:
            return True, "not enabled"

        if instance.instance and hasattr(instance.instance, "on_disable"):
            try:
                if not instance.instance.on_disable():
                    return False, "disable hook failed"
            except Exception as exc:  # noqa: BLE001
                logger.error("disable hook error for %s: %s", plugin_id, exc)

        instance.status = PluginStatus.DISABLED
        instance.disabled_at = time.monotonic()

        if self._audit_logger:
            self._audit_logger.log("plugin_disabled", resource=plugin_id)

        logger.info("plugin disabled: %s", plugin_id)
        return True, ""

    def uninstall(self, plugin_id: str) -> Tuple[bool, str]:
        with self._lock:
            instance = self._plugins.get(plugin_id)
        if instance is None:
            return False, f"plugin {plugin_id} not installed"

        # disable first if enabled
        if instance.status == PluginStatus.ENABLED:
            self.disable(plugin_id)

        if instance.instance and hasattr(instance.instance, "on_uninstall"):
            try:
                instance.instance.on_uninstall()
            except Exception as exc:  # noqa: BLE001
                logger.error("uninstall hook error for %s: %s", plugin_id, exc)

        with self._lock:
            del self._plugins[plugin_id]

        if self._audit_logger:
            self._audit_logger.log("plugin_uninstalled", resource=plugin_id)

        logger.info("plugin uninstalled: %s", plugin_id)
        return True, ""

    def update(self, plugin_id: str, new_path: str) -> Tuple[bool, str]:
        """Update a plugin to a new version."""
        with self._lock:
            instance = self._plugins.get(plugin_id)
        if instance is None:
            return False, f"plugin {plugin_id} not installed"

        new_manifest = self._loader.load_manifest(new_path)
        if new_manifest is None:
            return False, "no valid manifest in new path"
        if new_manifest.plugin_id != plugin_id:
            return False, "plugin ID mismatch"

        # check version is newer
        if not self._is_newer_version(new_manifest.version, instance.manifest.version):
            return False, f"new version {new_manifest.version} is not newer than {instance.manifest.version}"

        # uninstall old, install new
        self.uninstall(plugin_id)
        ok, err = self.install(new_path, grant_permissions=list(instance.granted_permissions))
        if not ok:
            return False, f"update failed: {err}"

        if self._audit_logger:
            self._audit_logger.log("plugin_updated", resource=plugin_id,
                                   details={"old_version": instance.manifest.version, "new_version": new_manifest.version})

        logger.info("plugin updated: %s to v%s", plugin_id, new_manifest.version)
        return True, ""

    def _is_newer_version(self, new: str, old: str) -> bool:
        try:
            new_parts = [int(x) for x in new.split(".")]
            old_parts = [int(x) for x in old.split(".")]
            # pad
            while len(new_parts) < len(old_parts):
                new_parts.append(0)
            while len(old_parts) < len(new_parts):
                old_parts.append(0)
            return new_parts > old_parts
        except ValueError:
            return new != old

    # -- queries --

    def get_plugin(self, plugin_id: str) -> Optional[PluginInstance]:
        with self._lock:
            return self._plugins.get(plugin_id)

    def list_plugins(self, plugin_type: Optional[PluginType] = None,
                     status: Optional[PluginStatus] = None) -> List[Dict[str, Any]]:
        with self._lock:
            results = []
            for instance in self._plugins.values():
                if plugin_type and instance.manifest.plugin_type != plugin_type:
                    continue
                if status and instance.status != status:
                    continue
                results.append(instance.to_dict())
            return results

    def get_enabled_plugins(self, plugin_type: Optional[PluginType] = None) -> List[PluginInstance]:
        with self._lock:
            results = []
            for instance in self._plugins.values():
                if instance.status != PluginStatus.ENABLED:
                    continue
                if plugin_type and instance.manifest.plugin_type != plugin_type:
                    continue
                results.append(instance)
            return results

    def get_plugin_stats(self) -> Dict[str, Any]:
        with self._lock:
            total = len(self._plugins)
            enabled = sum(1 for p in self._plugins.values() if p.status == PluginStatus.ENABLED)
            disabled = sum(1 for p in self._plugins.values() if p.status == PluginStatus.DISABLED)
            errored = sum(1 for p in self._plugins.values() if p.status == PluginStatus.ERROR)
            by_type = {}
            for p in self._plugins.values():
                t = p.manifest.plugin_type.value
                by_type[t] = by_type.get(t, 0) + 1
            return {
                "total": total,
                "enabled": enabled,
                "disabled": disabled,
                "errored": errored,
                "by_type": by_type,
            }

    # -- permissions --

    def grant_permission(self, plugin_id: str, permission: PluginPermission) -> bool:
        with self._lock:
            instance = self._plugins.get(plugin_id)
        if instance is None:
            return False
        instance.granted_permissions.add(permission)
        if self._audit_logger:
            self._audit_logger.log("permission_granted", resource=plugin_id,
                                   details={"permission": permission.value})
        return True

    def revoke_permission(self, plugin_id: str, permission: PluginPermission) -> bool:
        with self._lock:
            instance = self._plugins.get(plugin_id)
        if instance is None:
            return False
        instance.granted_permissions.discard(permission)
        if self._audit_logger:
            self._audit_logger.log("permission_revoked", resource=plugin_id,
                                   details={"permission": permission.value})
        return True

    # -- execution tracking --

    def record_execution(self, plugin_id: str, duration: float, success: bool) -> None:
        with self._lock:
            instance = self._plugins.get(plugin_id)
        if instance:
            instance.record_execution(duration, success)

    # -- plugin config --

    def get_plugin_config(self, plugin_id: str) -> Dict[str, Any]:
        with self._lock:
            instance = self._plugins.get(plugin_id)
        if instance is None:
            return {}
        return dict(instance.config)

    def set_plugin_config(self, plugin_id: str, config: Dict[str, Any]) -> bool:
        with self._lock:
            instance = self._plugins.get(plugin_id)
        if instance is None:
            return False
        instance.config = config
        if instance.instance and hasattr(instance.instance, "on_config_change"):
            for key, value in config.items():
                try:
                    instance.instance.on_config_change(key, None, value)
                except Exception as exc:  # noqa: BLE001
                    logger.error("config change hook error for %s: %s", plugin_id, exc)
        return True


# ---------------------------------------------------------------------------
# Plugin registry (discovery index)
# ---------------------------------------------------------------------------

@dataclass
class PluginRegistryEntry:
    """An entry in the plugin registry (marketplace index)."""

    plugin_id: str = ""
    name: str = ""
    version: str = ""
    author: str = ""
    description: str = ""
    plugin_type: str = ""
    download_url: str = ""
    homepage: str = ""
    tags: List[str] = field(default_factory=list)
    downloads: int = 0
    rating: float = 0.0

    def to_dict(self) -> dict:
        return {
            "plugin_id": self.plugin_id,
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "plugin_type": self.plugin_type,
            "download_url": self.download_url,
            "homepage": self.homepage,
            "tags": list(self.tags),
            "downloads": self.downloads,
            "rating": self.rating,
        }


class PluginRegistry:
    """Plugin registry/marketplace index."""

    def __init__(self):
        self._entries: Dict[str, PluginRegistryEntry] = {}
        self._lock = threading.RLock()

    def register(self, entry: PluginRegistryEntry) -> None:
        with self._lock:
            self._entries[entry.plugin_id] = entry

    def search(self, query: str = "", plugin_type: Optional[str] = None,
               tags: Optional[List[str]] = None) -> List[PluginRegistryEntry]:
        with self._lock:
            results = list(self._entries.values())
        if query:
            q = query.lower()
            results = [e for e in results if q in e.name.lower() or q in e.description.lower()]
        if plugin_type:
            results = [e for e in results if e.plugin_type == plugin_type]
        if tags:
            results = [e for e in results if any(t in e.tags for t in tags)]
        return results

    def get(self, plugin_id: str) -> Optional[PluginRegistryEntry]:
        with self._lock:
            return self._entries.get(plugin_id)

    def list_all(self) -> List[PluginRegistryEntry]:
        with self._lock:
            return list(self._entries.values())


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_plugin_manager(plugin_dirs: Optional[List[str]] = None, **kwargs) -> PluginManager:
    return PluginManager(plugin_dirs=plugin_dirs, **kwargs)


def create_plugin_loader(plugin_dirs: Optional[List[str]] = None) -> PluginLoader:
    return PluginLoader(plugin_dirs=plugin_dirs)


def create_plugin_registry() -> PluginRegistry:
    return PluginRegistry()


__all__ = [
    "PluginType", "PluginStatus", "PluginPermission",
    "PluginManifest", "PluginInstance", "PluginBase", "PluginContext",
    "PluginLoader", "PluginManager", "PluginRegistry", "PluginRegistryEntry",
    "create_plugin_manager", "create_plugin_loader", "create_plugin_registry",
]
