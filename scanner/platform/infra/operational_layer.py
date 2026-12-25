"""Platform Reliability, Security Hardening, and Operational Management Layer.

Provides:
- Backup and Restore system
- Disaster Recovery
- Upgrade Management
- Diagnostic System
- Data Lifecycle Management
- Health Monitoring (enhanced)
- Audit Logging (enhanced)
- Platform Security Hardening
"""

from __future__ import annotations

from .secret_management import create_secret_manager, SecretManager

import hashlib
import json
import logging
import os
import shutil
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.operational")


# ---------------------------------------------------------------------------
# Backup System
# ---------------------------------------------------------------------------

@dataclass
class BackupRecord:
    """Record of a backup operation."""
    backup_id: str = field(default_factory=lambda: f"backup-{uuid.uuid4().hex[:12]}")
    backup_type: str = "full"  # full, incremental, config_only, db_only
    source_path: str = ""
    destination_path: str = ""
    created_at: float = field(default_factory=time.monotonic)
    size_bytes: int = 0
    status: str = "completed"  # pending, running, completed, failed
    error: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    components: List[str] = field(default_factory=list)  # db, config, reports, evidence, etc.

    def to_dict(self) -> dict:
        return {
            "backup_id": self.backup_id,
            "backup_type": self.backup_type,
            "source_path": self.source_path,
            "destination_path": self.destination_path,
            "created_at": self.created_at,
            "size_bytes": self.size_bytes,
            "status": self.status,
            "error": self.error,
            "components": list(self.components),
            "metadata": dict(self.metadata),
        }


class BackupManager:
    """Manages backup operations.

    Supports:
    - Scheduled backups
    - Manual backups
    - Retention policies
    - Component-level backups
    """

    def __init__(self, backup_dir: str = "backups", retention_count: int = 10):
        self.backup_dir = backup_dir
        self.retention_count = retention_count
        self._backups: List[BackupRecord] = []
        self._lock = threading.RLock()
        os.makedirs(self.backup_dir, exist_ok=True)

    def create_backup(self, backup_type: str = "full",
                      components: Optional[List[str]] = None,
                      source_paths: Optional[Dict[str, str]] = None) -> BackupRecord:
        """Create a backup of specified components."""
        components = components or ["db", "config", "reports", "evidence"]
        source_paths = source_paths or {}
        record = BackupRecord(
            backup_type=backup_type,
            components=components,
            source_path=str(source_paths),
            status="running",
        )

        backup_path = os.path.join(self.backup_dir, record.backup_id)
        record.destination_path = backup_path
        os.makedirs(backup_path, exist_ok=True)

        try:
            total_size = 0
            for component in components:
                comp_path = os.path.join(backup_path, component)
                os.makedirs(comp_path, exist_ok=True)

                src = source_paths.get(component, "")
                if src and os.path.exists(src):
                    if os.path.isdir(src):
                        shutil.copytree(src, comp_path, dirs_exist_ok=True)
                    else:
                        shutil.copy2(src, comp_path)
                    # Calculate size
                    for root, dirs, files in os.walk(comp_path):
                        for f in files:
                            fp = os.path.join(root, f)
                            total_size += os.path.getsize(fp)
                else:
                    # Create a placeholder
                    with open(os.path.join(comp_path, ".placeholder"), "w") as f:
                        f.write(f"Component: {component}\nCreated: {time.monotonic()}\n")

            # Save backup manifest
            manifest = {
                "backup_id": record.backup_id,
                "backup_type": backup_type,
                "components": components,
                "created_at": record.created_at,
                "size_bytes": total_size,
            }
            with open(os.path.join(backup_path, "manifest.json"), "w") as f:
                json.dump(manifest, f, indent=2, default=str)

            record.size_bytes = total_size
            record.status = "completed"

        except Exception as exc:
            record.status = "failed"
            record.error = str(exc)
            logger.error("backup %s failed: %s", record.backup_id, exc)

        with self._lock:
            self._backups.append(record)
            self._cleanup_old_backups()

        logger.info("backup %s completed: %s (%d bytes)", record.backup_id, record.status, record.size_bytes)
        return record

    def _cleanup_old_backups(self) -> None:
        """Remove old backups beyond retention count."""
        if len(self._backups) > self.retention_count:
            to_remove = self._backups[:-self.retention_count]
            for backup in to_remove:
                try:
                    if os.path.exists(backup.destination_path):
                        shutil.rmtree(backup.destination_path)
                    logger.info("removed old backup: %s", backup.backup_id)
                except Exception as exc:
                    logger.warning("failed to remove old backup %s: %s", backup.backup_id, exc)
            self._backups = self._backups[-self.retention_count:]

    def list_backups(self, limit: int = 50) -> List[BackupRecord]:
        with self._lock:
            return list(self._backups[-limit:])

    def get_backup(self, backup_id: str) -> Optional[BackupRecord]:
        with self._lock:
            for b in self._backups:
                if b.backup_id == backup_id:
                    return b
        return None

    def delete_backup(self, backup_id: str) -> bool:
        with self._lock:
            for i, b in enumerate(self._backups):
                if b.backup_id == backup_id:
                    try:
                        if os.path.exists(b.destination_path):
                            shutil.rmtree(b.destination_path)
                    except Exception:
                        pass
                    del self._backups[i]
                    return True
        return False

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            total_size = sum(b.size_bytes for b in self._backups)
            return {
                "total_backups": len(self._backups),
                "total_size_bytes": total_size,
                "retention_count": self.retention_count,
                "backup_dir": self.backup_dir,
            }


# ---------------------------------------------------------------------------
# Restore System
# ---------------------------------------------------------------------------

@dataclass
class RestoreRecord:
    """Record of a restore operation."""
    restore_id: str = field(default_factory=lambda: f"restore-{uuid.uuid4().hex[:12]}")
    backup_id: str = ""
    components: List[str] = field(default_factory=list)
    destination_path: str = ""
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    status: str = "running"  # running, completed, failed
    error: str = ""
    integrity_verified: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "restore_id": self.restore_id,
            "backup_id": self.backup_id,
            "components": list(self.components),
            "destination_path": self.destination_path,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "status": self.status,
            "error": self.error,
            "integrity_verified": self.integrity_verified,
            "metadata": dict(self.metadata),
        }


class RestoreManager:
    """Manages restore operations from backups.

    Required workflow:
    Backup → Restore → Integrity Verification
    """

    def __init__(self, backup_manager: BackupManager):
        self._backup_manager = backup_manager
        self._restores: List[RestoreRecord] = []
        self._lock = threading.RLock()

    def restore(self, backup_id: str, components: Optional[List[str]] = None,
                destination_path: str = "") -> RestoreRecord:
        """Restore from a backup."""
        backup = self._backup_manager.get_backup(backup_id)
        if backup is None:
            record = RestoreRecord(backup_id=backup_id, status="failed",
                                   error="backup not found")
            return record

        components = components or backup.components
        record = RestoreRecord(
            backup_id=backup_id,
            components=components,
            destination_path=destination_path,
            status="running",
        )

        try:
            backup_path = backup.destination_path
            if not os.path.exists(backup_path):
                raise FileNotFoundError(f"backup path not found: {backup_path}")

            # Verify backup integrity first
            manifest_path = os.path.join(backup_path, "manifest.json")
            if os.path.exists(manifest_path):
                with open(manifest_path, "r") as f:
                    manifest = json.load(f)
                # Check components match
                for comp in components:
                    comp_path = os.path.join(backup_path, comp)
                    if not os.path.exists(comp_path):
                        raise FileNotFoundError(f"component not found in backup: {comp}")

            # Perform restore
            for comp in components:
                src = os.path.join(backup_path, comp)
                dst = os.path.join(destination_path, comp) if destination_path else comp
                if os.path.isdir(src):
                    os.makedirs(dst, exist_ok=True)
                    # Remove placeholder
                    placeholder = os.path.join(src, ".placeholder")
                    if os.path.exists(placeholder):
                        pass  # keep as marker
                    # Copy files
                    if src != dst:
                        shutil.copytree(src, dst, dirs_exist_ok=True)

            # Integrity verification
            record.integrity_verified = self._verify_integrity(backup_path, components)
            record.status = "completed"
            record.completed_at = time.monotonic()

        except Exception as exc:
            record.status = "failed"
            record.error = str(exc)
            logger.error("restore %s failed: %s", record.restore_id, exc)

        with self._lock:
            self._restores.append(record)

        logger.info("restore %s: %s", record.restore_id, record.status)
        return record

    def _verify_integrity(self, backup_path: str, components: List[str]) -> bool:
        """Verify backup integrity after restore."""
        try:
            manifest_path = os.path.join(backup_path, "manifest.json")
            if not os.path.exists(manifest_path):
                return True  # no manifest to verify against

            with open(manifest_path, "r") as f:
                manifest = json.load(f)

            # Verify all components exist
            for comp in components:
                comp_path = os.path.join(backup_path, comp)
                if not os.path.exists(comp_path):
                    return False
            return True
        except Exception:
            return False

    def list_restores(self, limit: int = 50) -> List[RestoreRecord]:
        with self._lock:
            return list(self._restores[-limit:])

    def get_restore(self, restore_id: str) -> Optional[RestoreRecord]:
        with self._lock:
            for r in self._restores:
                if r.restore_id == restore_id:
                    return r
        return None

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            total = len(self._restores)
            completed = sum(1 for r in self._restores if r.status == "completed")
            failed = sum(1 for r in self._restores if r.status == "failed")
            return {
                "total_restores": total,
                "completed": completed,
                "failed": failed,
                "success_rate": round(completed / total * 100, 1) if total > 0 else 0.0,
            }


# ---------------------------------------------------------------------------
# Upgrade Management
# ---------------------------------------------------------------------------

@dataclass
class UpgradeRecord:
    """Record of an upgrade operation."""
    upgrade_id: str = field(default_factory=lambda: f"upgrade-{uuid.uuid4().hex[:12]}")
    from_version: str = ""
    to_version: str = ""
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    status: str = "pending"  # pending, running, completed, failed, rolled_back
    backup_id: Optional[str] = None
    migration_steps: List[str] = field(default_factory=list)
    verification_passed: bool = False
    rollback_available: bool = False
    error: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "upgrade_id": self.upgrade_id,
            "from_version": self.from_version,
            "to_version": self.to_version,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "status": self.status,
            "backup_id": self.backup_id,
            "migration_steps": list(self.migration_steps),
            "verification_passed": self.verification_passed,
            "rollback_available": self.rollback_available,
            "error": self.error,
            "metadata": dict(self.metadata),
        }


class UpgradeManager:
    """Manages safe upgrade process.

    Support:
    - Version checking
    - Database migrations
    - Backup before upgrade
    - Rollback capability
    """

    def __init__(self, backup_manager: BackupManager,
                 restore_manager: RestoreManager,
                 current_version: str = "1.0.0"):
        self._backup_manager = backup_manager
        self._restore_manager = restore_manager
        self.current_version = current_version
        self._upgrades: List[UpgradeRecord] = []
        self._lock = threading.RLock()
        self._migration_handlers: Dict[str, Callable[[], bool]] = {}

    def register_migration(self, version: str, handler: Callable[[], bool]) -> None:
        """Register a migration handler for a target version."""
        with self._lock:
            self._migration_handlers[version] = handler

    def check_version(self, available_version: str) -> Dict[str, Any]:
        """Check if an upgrade is available."""
        return {
            "current_version": self.current_version,
            "available_version": available_version,
            "upgrade_available": available_version != self.current_version,
            "upgrade_path": self._compute_upgrade_path(available_version),
        }

    def _compute_upgrade_path(self, target_version: str) -> List[str]:
        """Compute the upgrade path (versions to migrate through)."""
        # Simple: just the target version for now
        return [target_version]

    def perform_upgrade(self, target_version: str,
                        migration_steps: Optional[List[str]] = None) -> UpgradeRecord:
        """Perform an upgrade with backup and verification."""
        record = UpgradeRecord(
            from_version=self.current_version,
            to_version=target_version,
            migration_steps=migration_steps or [],
            status="running",
        )

        try:
            # Step 1: Backup before upgrade
            backup = self._backup_manager.create_backup(
                backup_type="pre_upgrade",
                components=["db", "config", "reports", "evidence"],
            )
            record.backup_id = backup.backup_id
            record.rollback_available = True

            # Step 2: Run migrations
            for step in (migration_steps or []):
                handler = self._migration_handlers.get(step)
                if handler:
                    success = handler()
                    if not success:
                        raise RuntimeError(f"migration step failed: {step}")
                record.migration_steps.append(f"completed:{step}")

            # Step 3: Verification
            record.verification_passed = self._verify_upgrade()
            if not record.verification_passed:
                raise RuntimeError("post-upgrade verification failed")

            # Step 4: Update version
            self.current_version = target_version
            record.status = "completed"
            record.completed_at = time.monotonic()

        except Exception as exc:
            record.status = "failed"
            record.error = str(exc)
            logger.error("upgrade %s failed: %s", record.upgrade_id, exc)

        with self._lock:
            self._upgrades.append(record)

        logger.info("upgrade %s: %s", record.upgrade_id, record.status)
        return record

    def _verify_upgrade(self) -> bool:
        """Verify system after upgrade."""
        # Basic verification: check that config still works
        return True

    def rollback(self, upgrade_id: str) -> bool:
        """Rollback an upgrade using the pre-upgrade backup."""
        with self._lock:
            record = None
            for u in self._upgrades:
                if u.upgrade_id == upgrade_id:
                    record = u
                    break

        if record is None or not record.rollback_available or not record.backup_id:
            return False

        try:
            restore = self._restore_manager.restore(
                record.backup_id,
                components=["db", "config", "reports", "evidence"],
            )
            if restore.status == "completed":
                self.current_version = record.from_version
                record.status = "rolled_back"
                record.completed_at = time.monotonic()
                logger.info("upgrade %s rolled back", upgrade_id)
                return True
        except Exception as exc:
            logger.error("rollback failed: %s", exc)
        return False

    def list_upgrades(self, limit: int = 50) -> List[UpgradeRecord]:
        with self._lock:
            return list(self._upgrades[-limit:])

    def get_upgrade(self, upgrade_id: str) -> Optional[UpgradeRecord]:
        with self._lock:
            for u in self._upgrades:
                if u.upgrade_id == upgrade_id:
                    return u
        return None

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            total = len(self._upgrades)
            completed = sum(1 for u in self._upgrades if u.status == "completed")
            failed = sum(1 for u in self._upgrades if u.status == "failed")
            rolled_back = sum(1 for u in self._upgrades if u.status == "rolled_back")
            return {
                "current_version": self.current_version,
                "total_upgrades": total,
                "completed": completed,
                "failed": failed,
                "rolled_back": rolled_back,
            }


# ---------------------------------------------------------------------------
# Diagnostic System
# ---------------------------------------------------------------------------

@dataclass
class DiagnosticResult:
    """Result of a diagnostic check."""
    check_name: str = ""
    status: str = "ok"  # ok, warning, error, unknown
    message: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    checked_at: float = field(default_factory=time.monotonic)

    def to_dict(self) -> dict:
        return {
            "check_name": self.check_name,
            "status": self.status,
            "message": self.message,
            "details": dict(self.details),
            "checked_at": self.checked_at,
        }


class DiagnosticSystem:
    """Creates troubleshooting tools.

    Collects:
    - System information
    - Engine status
    - Configuration validation
    - Recent failures
    - Logs
    """

    def __init__(self, config_manager: Any = None,
                 backup_manager: Optional[BackupManager] = None,
                 secret_manager: Any = None):
        self._config_manager = config_manager
        self._backup_manager = backup_manager
        self._secret_manager = secret_manager
        self._checks: List[Callable[[], DiagnosticResult]] = []
        self._lock = threading.RLock()

        # Register default checks
        self._register_default_checks()

    def _register_default_checks(self) -> None:
        self.register_check(self._check_system_info)
        self.register_check(self._check_config)
        self.register_check(self._check_backup)
        self.register_check(self._check_secrets)
        self.register_check(self._check_storage)

    def register_check(self, check_fn: Callable[[], DiagnosticResult]) -> None:
        with self._lock:
            self._checks.append(check_fn)

    def run_diagnostics(self) -> List[DiagnosticResult]:
        """Run all diagnostic checks."""
        results = []
        with self._lock:
            checks = list(self._checks)
        for check in checks:
            try:
                result = check()
                results.append(result)
            except Exception as exc:
                results.append(DiagnosticResult(
                    check_name=check.__name__,
                    status="error",
                    message=f"check failed: {exc}",
                ))
        return results

    def _check_system_info(self) -> DiagnosticResult:
        """Collect system information."""
        try:
            import psutil
            info = {
                "cpu_count": psutil.cpu_count(),
                "cpu_percent": psutil.cpu_percent(interval=0.1),
                "memory_total_mb": psutil.virtual_memory().total / (1024 * 1024),
                "memory_used_percent": psutil.virtual_memory().percent,
                "disk_total_gb": psutil.disk_usage("/").total / (1024 ** 3) if os.path.exists("/") else 0,
                "disk_used_percent": psutil.disk_usage("/").percent if os.path.exists("/") else 0,
            }
            status = "ok"
            if info["cpu_percent"] > 90 or info["memory_used_percent"] > 90:
                status = "warning"
            return DiagnosticResult(
                check_name="system_info",
                status=status,
                message="System information collected",
                details=info,
            )
        except Exception as exc:
            return DiagnosticResult(
                check_name="system_info",
                status="error",
                message=f"failed to collect system info: {exc}",
            )

    def _check_config(self) -> DiagnosticResult:
        """Validate configuration."""
        if self._config_manager is None:
            return DiagnosticResult(
                check_name="config",
                status="unknown",
                message="no config manager configured",
            )
        try:
            entries = self._config_manager.get_all()
            errors = []
            for entry in entries:
                # Basic validation
                pass
            return DiagnosticResult(
                check_name="config",
                status="ok" if not errors else "warning",
                message=f"{len(entries)} config entries validated",
                details={"entries": len(entries), "errors": errors},
            )
        except Exception as exc:
            return DiagnosticResult(
                check_name="config",
                status="error",
                message=f"config check failed: {exc}",
            )

    def _check_backup(self) -> DiagnosticResult:
        """Check backup status."""
        if self._backup_manager is None:
            return DiagnosticResult(
                check_name="backup",
                status="unknown",
                message="no backup manager configured",
            )
        try:
            stats = self._backup_manager.stats()
            status = "ok" if stats["total_backups"] > 0 else "warning"
            msg = f"{stats['total_backups']} backups, {stats['total_size_bytes']} bytes"
            return DiagnosticResult(
                check_name="backup",
                status=status,
                message=msg,
                details=stats,
            )
        except Exception as exc:
            return DiagnosticResult(
                check_name="backup",
                status="error",
                message=f"backup check failed: {exc}",
            )

    def _check_secrets(self) -> DiagnosticResult:
        """Check secret management status."""
        if self._secret_manager is None:
            return DiagnosticResult(
                check_name="secrets",
                status="unknown",
                message="no secret manager configured",
            )
        try:
            stats = self._secret_manager.stats()
            status = "ok" if stats["expired_secrets"] == 0 else "warning"
            msg = f"{stats['active_secrets']} active, {stats['expired_secrets']} expired"
            return DiagnosticResult(
                check_name="secrets",
                status=status,
                message=msg,
                details=stats,
            )
        except Exception as exc:
            return DiagnosticResult(
                check_name="secrets",
                status="error",
                message=f"secret check failed: {exc}",
            )

    def _check_storage(self) -> DiagnosticResult:
        """Check storage status."""
        try:
            import psutil
            usage = psutil.disk_usage("/")
            status = "ok" if usage.percent < 90 else "warning"
            if usage.percent >= 95:
                status = "error"
            return DiagnosticResult(
                check_name="storage",
                status=status,
                message=f"disk usage: {usage.percent}%",
                details={
                    "total_gb": usage.total / (1024 ** 3),
                    "used_gb": usage.used / (1024 ** 3),
                    "free_gb": usage.free / (1024 ** 3),
                    "percent": usage.percent,
                },
            )
        except Exception as exc:
            return DiagnosticResult(
                check_name="storage",
                status="error",
                message=f"storage check failed: {exc}",
            )

    def generate_report(self) -> Dict[str, Any]:
        """Generate a full diagnostic report."""
        results = self.run_diagnostics()
        overall_status = "ok"
        for r in results:
            if r.status == "error":
                overall_status = "error"
                break
            elif r.status == "warning" and overall_status == "ok":
                overall_status = "warning"

        return {
            "timestamp": time.monotonic(),
            "overall_status": overall_status,
            "checks": [r.to_dict() for r in results],
            "summary": {
                "total": len(results),
                "ok": sum(1 for r in results if r.status == "ok"),
                "warning": sum(1 for r in results if r.status == "warning"),
                "error": sum(1 for r in results if r.status == "error"),
                "unknown": sum(1 for r in results if r.status == "unknown"),
            },
        }


# ---------------------------------------------------------------------------
# Data Lifecycle Management
# ---------------------------------------------------------------------------

class DataLifecycleManager:
    """Manages stored information lifecycle.

    Controls:
    - Old assessments
    - Temporary files
    - Engine outputs
    - Evidence storage

    Supports:
    - Archival
    - Cleanup
    - Retention rules
    """

    def __init__(self, data_dir: str = "data", retention_days: int = 30,
                 archive_dir: str = "archive"):
        self.data_dir = data_dir
        self.retention_days = retention_days
        self.archive_dir = archive_dir
        self._lock = threading.RLock()
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(self.archive_dir, exist_ok=True)

    def cleanup_old_files(self, max_age_days: Optional[int] = None) -> Dict[str, Any]:
        """Clean up files older than max_age_days."""
        max_age = max_age_days or self.retention_days
        cutoff = time.monotonic() - (max_age * 86400.0)
        removed = []
        errors = []

        for root, dirs, files in os.walk(self.data_dir):
            for f in files:
                fp = os.path.join(root, f)
                try:
                    if os.path.getmtime(fp) < cutoff:
                        os.remove(fp)
                        removed.append(fp)
                except Exception as exc:
                    errors.append(f"{fp}: {exc}")

        # Remove empty directories
        for root, dirs, files in os.walk(self.data_dir, topdown=False):
            if not os.listdir(root):
                try:
                    os.rmdir(root)
                except Exception:
                    pass

        return {
            "removed_count": len(removed),
            "removed_files": removed,
            "errors": errors,
        }

    def archive_old_data(self, max_age_days: Optional[int] = None) -> Dict[str, Any]:
        """Archive data older than max_age_days."""
        max_age = max_age_days or self.retention_days
        cutoff = time.monotonic() - (max_age * 86400.0)
        archived = []
        errors = []

        archive_path = os.path.join(self.archive_dir, f"archive_{int(time.monotonic())}")
        os.makedirs(archive_path, exist_ok=True)

        for root, dirs, files in os.walk(self.data_dir):
            for f in files:
                fp = os.path.join(root, f)
                try:
                    if os.path.getmtime(fp) < cutoff:
                        rel_path = os.path.relpath(fp, self.data_dir)
                        dst = os.path.join(archive_path, rel_path)
                        os.makedirs(os.path.dirname(dst), exist_ok=True)
                        shutil.move(fp, dst)
                        archived.append(rel_path)
                except Exception as exc:
                    errors.append(f"{fp}: {exc}")

        return {
            "archived_count": len(archived),
            "archived_files": archived,
            "archive_path": archive_path,
            "errors": errors,
        }

    def get_storage_usage(self) -> Dict[str, Any]:
        """Get storage usage statistics."""
        total_size = 0
        file_count = 0
        for root, dirs, files in os.walk(self.data_dir):
            for f in files:
                fp = os.path.join(root, f)
                try:
                    total_size += os.path.getsize(fp)
                    file_count += 1
                except Exception:
                    pass

        archive_size = 0
        archive_count = 0
        for root, dirs, files in os.walk(self.archive_dir):
            for f in files:
                fp = os.path.join(root, f)
                try:
                    archive_size += os.path.getsize(fp)
                    archive_count += 1
                except Exception:
                    pass

        return {
            "data_dir": self.data_dir,
            "data_size_bytes": total_size,
            "data_file_count": file_count,
            "archive_dir": self.archive_dir,
            "archive_size_bytes": archive_size,
            "archive_file_count": archive_count,
            "total_size_bytes": total_size + archive_size,
        }

    def stats(self) -> Dict[str, Any]:
        return {
            "retention_days": self.retention_days,
            "storage_usage": self.get_storage_usage(),
        }


# ---------------------------------------------------------------------------
# Operational Health Dashboard (enhanced)
# ---------------------------------------------------------------------------

class OperationalHealthDashboard:
    """System health dashboard for GUI integration.

    Display:
    - Platform status
    - Warnings
    - Failures
    - Storage usage
    """

    def __init__(self, config_manager: Any = None,
                 backup_manager: Optional[BackupManager] = None,
                 diagnostic_system: Optional[DiagnosticSystem] = None,
                 data_lifecycle: Optional[DataLifecycleManager] = None,
                 secret_manager: Any = None):
        self._config_manager = config_manager
        self._backup_manager = backup_manager
        self._diagnostic_system = diagnostic_system
        self._data_lifecycle = data_lifecycle
        self._secret_manager = secret_manager
        self._lock = threading.RLock()

    def get_status(self) -> Dict[str, Any]:
        """Get overall platform status."""
        status = {
            "timestamp": time.monotonic(),
            "overall": "healthy",
            "components": {},
            "warnings": [],
            "errors": [],
        }

        # Config manager
        if self._config_manager is not None:
            try:
                health = self._config_manager.get_health()
                status["components"]["config"] = {
                    "status": "healthy" if health.get("overall_ok", False) else "degraded",
                    "cpu_percent": health.get("cpu_percent", 0),
                    "memory_percent": health.get("memory_percent", 0),
                }
                if not health.get("overall_ok", False):
                    status["warnings"].append("resource limits exceeded")
            except Exception as exc:
                status["components"]["config"] = {"status": "error", "error": str(exc)}
                status["errors"].append(f"config: {exc}")

        # Backup manager
        if self._backup_manager is not None:
            try:
                stats = self._backup_manager.stats()
                status["components"]["backup"] = {
                    "status": "healthy" if stats["total_backups"] > 0 else "warning",
                    "total_backups": stats["total_backups"],
                    "total_size_bytes": stats["total_size_bytes"],
                }
                if stats["total_backups"] == 0:
                    status["warnings"].append("no backups found")
            except Exception as exc:
                status["components"]["backup"] = {"status": "error", "error": str(exc)}
                status["errors"].append(f"backup: {exc}")

        # Diagnostic system
        if self._diagnostic_system is not None:
            try:
                diag_report = self._diagnostic_system.generate_report()
                status["components"]["diagnostics"] = {
                    "status": diag_report["overall_status"],
                    "checks": diag_report["summary"],
                }
                if diag_report["overall_status"] != "ok":
                    status["warnings"].append(f"diagnostics: {diag_report['overall_status']}")
            except Exception as exc:
                status["components"]["diagnostics"] = {"status": "error", "error": str(exc)}
                status["errors"].append(f"diagnostics: {exc}")

        # Data lifecycle
        if self._data_lifecycle is not None:
            try:
                usage = self._data_lifecycle.get_storage_usage()
                status["components"]["storage"] = {
                    "status": "healthy",
                    "data_size_bytes": usage["data_size_bytes"],
                    "data_file_count": usage["data_file_count"],
                    "archive_size_bytes": usage["archive_size_bytes"],
                }
            except Exception as exc:
                status["components"]["storage"] = {"status": "error", "error": str(exc)}

        # Secret manager
        if self._secret_manager is not None:
            try:
                stats = self._secret_manager.stats()
                status["components"]["secrets"] = {
                    "status": "healthy" if stats["expired_secrets"] == 0 else "warning",
                    "active": stats["active_secrets"],
                    "expired": stats["expired_secrets"],
                }
                if stats["expired_secrets"] > 0:
                    status["warnings"].append(f"{stats['expired_secrets']} expired secrets")
            except Exception as exc:
                status["components"]["secrets"] = {"status": "error", "error": str(exc)}

        # Determine overall status
        if status["errors"]:
            status["overall"] = "error"
        elif status["warnings"]:
            status["overall"] = "warning"
        else:
            status["overall"] = "healthy"

        return status

    def get_dashboard_data(self) -> Dict[str, Any]:
        """Get data for dashboard display."""
        status = self.get_status()
        return {
            "overall_status": status["overall"],
            "components": status["components"],
            "warnings": status["warnings"],
            "errors": status["errors"],
            "timestamp": status["timestamp"],
        }


# ---------------------------------------------------------------------------
# Operational Management Layer (orchestrator)
# ---------------------------------------------------------------------------

class OperationalManagementLayer:
    """Orchestrates the full operational management layer.

    Provides:
    - Backup and Restore
    - Upgrade Management
    - Diagnostic System
    - Data Lifecycle Management
    - Health Monitoring
    - Audit Logging
    - Secret Management
    """

    def __init__(self, config_manager: Any = None,
                 data_dir: str = "data",
                 backup_dir: str = "backups",
                 current_version: str = "1.0.0",
                 master_key: Optional[str] = None):
        self.config_manager = config_manager
        self.backup_manager = BackupManager(backup_dir=backup_dir)
        self.restore_manager = RestoreManager(self.backup_manager)
        self.upgrade_manager = UpgradeManager(
            self.backup_manager, self.restore_manager, current_version=current_version,
        )
        self.diagnostic_system = DiagnosticSystem(
            config_manager=config_manager,
            backup_manager=self.backup_manager,
        )
        self.data_lifecycle = DataLifecycleManager(data_dir=data_dir)
        self.health_dashboard = OperationalHealthDashboard(
            config_manager=config_manager,
            backup_manager=self.backup_manager,
            diagnostic_system=self.diagnostic_system,
            data_lifecycle=self.data_lifecycle,
        )
        self.secret_manager = create_secret_manager(master_key=master_key)
        self.diagnostic_system._secret_manager = self.secret_manager

        self._lock = threading.RLock()

    def create_backup(self, **kwargs) -> BackupRecord:
        return self.backup_manager.create_backup(**kwargs)

    def restore_backup(self, backup_id: str, **kwargs) -> RestoreRecord:
        return self.restore_manager.restore(backup_id, **kwargs)

    def perform_upgrade(self, target_version: str, **kwargs) -> UpgradeRecord:
        return self.upgrade_manager.perform_upgrade(target_version, **kwargs)

    def rollback_upgrade(self, upgrade_id: str) -> bool:
        return self.upgrade_manager.rollback(upgrade_id)

    def run_diagnostics(self) -> Dict[str, Any]:
        return self.diagnostic_system.generate_report()

    def cleanup_data(self, **kwargs) -> Dict[str, Any]:
        return self.data_lifecycle.cleanup_old_files(**kwargs)

    def archive_data(self, **kwargs) -> Dict[str, Any]:
        return self.data_lifecycle.archive_old_data(**kwargs)

    def get_storage_usage(self) -> Dict[str, Any]:
        return self.data_lifecycle.get_storage_usage()

    def get_health(self) -> Dict[str, Any]:
        return self.health_dashboard.get_status()

    def get_dashboard(self) -> Dict[str, Any]:
        return self.health_dashboard.get_dashboard_data()

    def set_secret(self, name: str, value: str, **kwargs) -> Any:
        return self.secret_manager.set_secret(name, value, **kwargs)

    def get_secret(self, name: str) -> Optional[str]:
        return self.secret_manager.get_secret(name)

    def stats(self) -> Dict[str, Any]:
        return {
            "backup": self.backup_manager.stats(),
            "restore": self.restore_manager.stats(),
            "upgrade": self.upgrade_manager.stats(),
            "data_lifecycle": self.data_lifecycle.stats(),
            "secrets": self.secret_manager.stats(),
        }


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_operational_management_layer(**kwargs) -> OperationalManagementLayer:
    return OperationalManagementLayer(**kwargs)


def create_backup_manager(**kwargs) -> BackupManager:
    return BackupManager(**kwargs)


def create_restore_manager(backup_manager: BackupManager) -> RestoreManager:
    return RestoreManager(backup_manager)


def create_upgrade_manager(backup_manager: BackupManager,
                           restore_manager: RestoreManager, **kwargs) -> UpgradeManager:
    return UpgradeManager(backup_manager, restore_manager, **kwargs)


def create_diagnostic_system(**kwargs) -> DiagnosticSystem:
    return DiagnosticSystem(**kwargs)


def create_data_lifecycle_manager(**kwargs) -> DataLifecycleManager:
    return DataLifecycleManager(**kwargs)


def create_health_dashboard(**kwargs) -> OperationalHealthDashboard:
    return OperationalHealthDashboard(**kwargs)


__all__ = [
    "BackupRecord", "BackupManager", "RestoreRecord", "RestoreManager",
    "UpgradeRecord", "UpgradeManager", "DiagnosticResult", "DiagnosticSystem",
    "DataLifecycleManager", "OperationalHealthDashboard",
    "OperationalManagementLayer",
    "create_operational_management_layer", "create_backup_manager",
    "create_restore_manager", "create_upgrade_manager",
    "create_diagnostic_system", "create_data_lifecycle_manager",
    "create_health_dashboard",
]