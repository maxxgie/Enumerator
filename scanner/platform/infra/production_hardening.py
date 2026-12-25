"""Security, Reliability, and Production Hardening Layer.

Provides production-grade security, reliability, and hardening utilities
for the Enumerator platform.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from cryptography.fernet import Fernet

logger = logging.getLogger("enumerator.infra.hardening")


# ---------------------------------------------------------------------------
# Secret management
# ---------------------------------------------------------------------------

class SecretManager:
    """Manage secrets securely. Encrypts at rest, masks in logs."""

    def __init__(self, master_key: Optional[str] = None):
        # Generate a proper Fernet key from the master key
        if master_key:
            # Derive a 32-byte key from the master key and hash it
            key_material = hashlib.sha256(master_key.encode()).digest()
            # Fernet requires key material that encodes to a valid token
            # We base64-encode the sha256 output to get a valid Fernet key
            fernet_key = base64.urlsafe_b64encode(key_material)
            self._fernet = Fernet(fernet_key)
        else:
            # Try to get from environment, generate if not present
            env_key = os.environ.get("ENUMERATOR_MASTER_KEY")
            if env_key:
                key_material = hashlib.sha256(env_key.encode()).digest()
                fernet_key = base64.urlsafe_b64encode(key_material)
                self._fernet = Fernet(fernet_key)
            else:
                # Generate a new key and warn
                import warnings
                warnings.warn(
                    "No ENUMERATOR_MASTER_KEY set; generating ephemeral key. "
                    "Secrets will not persist across restarts.",
                    stacklevel=2,
                )
                key_material = os.urandom(32)
                fernet_key = base64.urlsafe_b64encode(key_material)
                self._fernet = Fernet(fernet_key)

        self._secrets: Dict[str, str] = {}
        self._lock = threading.RLock()
        self._access_log: List[Dict[str, Any]] = []

    def store(self, name: str, value: str, accessed_by: str = "system") -> bool:
        """Store a secret. Returns True on success."""
        with self._lock:
            # Encrypt using Fernet
            encrypted_bytes = self._fernet.encrypt(value.encode())
            self._secrets[name] = encrypted_bytes.decode()
            self._log_access(name, "store", accessed_by)
            return True

    def retrieve(self, name: str, accessed_by: str = "system") -> Optional[str]:
        """Retrieve a secret. Returns None if not found."""
        with self._lock:
            encrypted = self._secrets.get(name)
            if encrypted is None:
                return None
            try:
                decrypted_bytes = self._fernet.decrypt(encrypted.encode())
                decrypted = decrypted_bytes.decode()
                self._log_access(name, "retrieve", accessed_by)
                return decrypted
            except Exception as exc:  # noqa: BLE001
                logger.error("failed to decrypt secret %s: %s", name, exc)
                return None

    def delete(self, name: str, accessed_by: str = "system") -> bool:
        with self._lock:
            if name in self._secrets:
                del self._secrets[name]
                self._log_access(name, "delete", accessed_by)
                return True
            return False

    def list_names(self) -> List[str]:
        with self._lock:
            return list(self._secrets.keys())

    def exists(self, name: str) -> bool:
        with self._lock:
            return name in self._secrets

    @staticmethod
    def mask(value: str, visible_chars: int = 4) -> str:
        """Mask a secret value for display."""
        if not value or len(value) <= visible_chars:
            return "***"
        return value[:visible_chars] + "*" * (len(value) - visible_chars)

    def _log_access(self, name: str, action: str, accessed_by: str) -> None:
        self._access_log.append(
            {
                "secret_name": name,
                "action": action,
                "accessed_by": accessed_by,
                "timestamp": time.monotonic(),
            }
        )
        if len(self._access_log) > 10000:
            self._access_log = self._access_log[-5000:]

    def get_access_log(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._access_log[-limit:])

    def redact_from_text(self, text: str) -> str:
        """Redact any known secret values from text (for logging).

        Retrieve each secret's decrypted value (via Fernet) and replace
        it in the text so secret values never leak into logs.
        """
        result = text
        with self._lock:
            for name, encrypted in self._secrets.items():
                try:
                    decrypted = self._fernet.decrypt(encrypted.encode()).decode()
                    if decrypted and decrypted in result:
                        result = result.replace(decrypted, f"[REDACTED:{name}]")
                except Exception:  # noqa: BLE001
                    pass
        return result


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

class InputValidator:
    """Validate and sanitize external inputs."""

    # Common dangerous patterns
    _PATH_TRAVERSAL = re.compile(r"\.\.[/\\]")
    _SHELL_INJECTION = re.compile(r"[;&|`$(){}]")
    _SQL_INJECTION = re.compile(r"(?i)(union\s+select|drop\s+table|insert\s+into|--|;)")
    _XSS = re.compile(r"<script|javascript:|onerror=|onload=", re.IGNORECASE)

    @staticmethod
    def validate_target(target: str) -> Tuple[bool, str]:
        """Validate a scan target (domain, IP, URL)."""
        if not target or not isinstance(target, str):
            return False, "target is required"
        target = target.strip()
        if len(target) > 2048:
            return False, "target too long"
        if len(target) < 1:
            return False, "target too short"
        # basic domain/IP/URL validation
        if InputValidator._PATH_TRAVERSAL.search(target):
            return False, "path traversal detected"
        if InputValidator._SHELL_INJECTION.search(target):
            return False, "shell injection detected"
        return True, ""

    @staticmethod
    def validate_path(path: str, must_exist: bool = False) -> Tuple[bool, str]:
        """Validate a file path."""
        if not path or not isinstance(path, str):
            return False, "path is required"
        if InputValidator._PATH_TRAVERSAL.search(path):
            return False, "path traversal detected"
        if must_exist and not os.path.exists(path):
            return False, f"path does not exist: {path}"
        return True, ""

    @staticmethod
    def validate_config_value(key: str, value: Any, rules: Dict[str, Any]) -> Tuple[bool, str]:
        """Validate a configuration value against rules."""
        if "required" in rules and rules["required"] and value is None:
            return False, f"{key} is required"
        if "min" in rules and value is not None:
            try:
                if float(value) < float(rules["min"]):
                    return False, f"{key} must be >= {rules['min']}"
            except (ValueError, TypeError):
                return False, f"{key} must be numeric"
        if "max" in rules and value is not None:
            try:
                if float(value) > float(rules["max"]):
                    return False, f"{key} must be <= {rules['max']}"
            except (ValueError, TypeError):
                return False, f"{key} must be numeric"
        if "allowed" in rules and value is not None:
            if value not in rules["allowed"]:
                return False, f"{key} must be one of {rules['allowed']}"
        if "max_length" in rules and isinstance(value, str):
            if len(value) > rules["max_length"]:
                return False, f"{key} exceeds max length {rules['max_length']}"
        if "pattern" in rules and isinstance(value, str):
            if not re.match(rules["pattern"], value):
                return False, f"{key} does not match required pattern"
        return True, ""

    @staticmethod
    def sanitize_string(value: str, max_length: int = 10000) -> str:
        """Sanitize a string input."""
        if not isinstance(value, str):
            value = str(value)
        value = value.strip()
        if len(value) > max_length:
            value = value[:max_length]
        return value

    @staticmethod
    def validate_api_request(data: Dict[str, Any], required_fields: List[str]) -> Tuple[bool, str]:
        """Validate an API request has required fields."""
        if not isinstance(data, dict):
            return False, "request body must be a JSON object"
        for field_name in required_fields:
            if field_name not in data:
                return False, f"missing required field: {field_name}"
        return True, ""

    @staticmethod
    def check_shell_injection(value: str) -> bool:
        """Return True if shell injection is detected."""
        return bool(InputValidator._SHELL_INJECTION.search(value))

    @staticmethod
    def check_path_traversal(value: str) -> bool:
        """Return True if path traversal is detected."""
        return bool(InputValidator._PATH_TRAVERSAL.search(value))


# ---------------------------------------------------------------------------
# Audit logging
# ---------------------------------------------------------------------------

class AuditLogger:
    """Professional audit logging for security and compliance."""

    def __init__(self, log_file: Optional[str] = None, max_entries: int = 100000):
        self.log_file = log_file
        self.max_entries = max_entries
        self._entries: List[Dict[str, Any]] = []
        self._lock = threading.RLock()
        self._listeners: List[Callable[[Dict[str, Any]], None]] = []

    def log(self, action: str, actor: str = "system", resource: str = "",
            details: Optional[Dict[str, Any]] = None, severity: str = "info") -> None:
        """Log an audit event."""
        entry = {
            "audit_id": str(uuid.uuid4()),
            "timestamp": time.monotonic(),
            "action": action,
            "actor": actor,
            "resource": resource,
            "details": details or {},
            "severity": severity,
        }
        with self._lock:
            self._entries.append(entry)
            if len(self._entries) > self.max_entries:
                self._entries = self._entries[-self.max_entries // 2:]

        # write to file if configured
        if self.log_file:
            try:
                os.makedirs(os.path.dirname(self.log_file) or ".", exist_ok=True)
                with open(self.log_file, "a") as f:
                    f.write(json.dumps(entry, default=str) + "\n")
            except Exception as exc:  # noqa: BLE001
                logger.error("audit log write failed: %s", exc)

        # notify listeners
        for cb in self._listeners:
            try:
                cb(entry)
            except Exception as exc:  # noqa: BLE001
                logger.error("audit listener failed: %s", exc)

        logger.info("AUDIT: %s by %s on %s", action, actor, resource)

    def on_event(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        self._listeners.append(callback)

    def query(self, action: Optional[str] = None, actor: Optional[str] = None,
              resource: Optional[str] = None, severity: Optional[str] = None,
              limit: int = 100) -> List[Dict[str, Any]]:
        """Query audit log."""
        with self._lock:
            results = list(self._entries)
        if action:
            results = [e for e in results if e["action"] == action]
        if actor:
            results = [e for e in results if e["actor"] == actor]
        if resource:
            results = [e for e in results if e["resource"] == resource]
        if severity:
            results = [e for e in results if e["severity"] == severity]
        return results[-limit:]

    def get_recent(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._entries[-limit:])

    def count_by_action(self) -> Dict[str, int]:
        with self._lock:
            counts = defaultdict(int)
            for e in self._entries:
                counts[e["action"]] += 1
            return dict(counts)

    def export(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._entries)


# ---------------------------------------------------------------------------
# Circuit breaker
# ---------------------------------------------------------------------------

class CircuitState(str, Enum):
    CLOSED = "closed"      # normal operation
    OPEN = "open"          # failing, reject calls
    HALF_OPEN = "half_open"  # testing recovery


class CircuitBreaker:
    """Circuit breaker for fault tolerance."""

    def __init__(self, name: str = "", failure_threshold: int = 5,
                 recovery_timeout: float = 30.0, success_threshold: int = 2):
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.success_threshold = success_threshold
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._success_count = 0
        self._last_failure_time = 0.0
        self._lock = threading.RLock()

    @property
    def state(self) -> CircuitState:
        with self._lock:
            if self._state == CircuitState.OPEN:
                if time.monotonic() - self._last_failure_time >= self.recovery_timeout:
                    self._state = CircuitState.HALF_OPEN
                    self._success_count = 0
            return self._state

    def allow_request(self) -> bool:
        """Check if a request should be allowed."""
        s = self.state
        if s == CircuitState.CLOSED:
            return True
        if s == CircuitState.HALF_OPEN:
            return True
        return False

    def record_success(self) -> None:
        with self._lock:
            if self._state == CircuitState.HALF_OPEN:
                self._success_count += 1
                if self._success_count >= self.success_threshold:
                    self._state = CircuitState.CLOSED
                    self._failure_count = 0
                    logger.info("circuit breaker %s closed (recovered)", self.name)
            elif self._state == CircuitState.CLOSED:
                self._failure_count = 0

    def record_failure(self) -> None:
        with self._lock:
            self._failure_count += 1
            self._last_failure_time = time.monotonic()
            if self._failure_count >= self.failure_threshold:
                self._state = CircuitState.OPEN
                logger.warning("circuit breaker %s opened (failures=%d)", self.name, self._failure_count)

    def reset(self) -> None:
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._success_count = 0

    def get_status(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "state": self.state.value,
            "failure_count": self._failure_count,
            "success_count": self._success_count,
            "failure_threshold": self.failure_threshold,
        }


# ---------------------------------------------------------------------------
# Rate limiter
# ---------------------------------------------------------------------------

class RateLimiter:
    """Token bucket rate limiter."""

    def __init__(self, max_requests: int = 100, window_seconds: float = 60.0):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: Dict[str, deque] = defaultdict(deque)
        self._lock = threading.RLock()

    def allow(self, key: str = "default") -> bool:
        """Check if a request is allowed."""
        now = time.monotonic()
        with self._lock:
            q = self._requests[key]
            # remove expired
            while q and q[0] < now - self.window_seconds:
                q.popleft()
            if len(q) < self.max_requests:
                q.append(now)
                return True
            return False

    def remaining(self, key: str = "default") -> int:
        now = time.monotonic()
        with self._lock:
            q = self._requests[key]
            while q and q[0] < now - self.window_seconds:
                q.popleft()
            return max(0, self.max_requests - len(q))

    def reset(self, key: Optional[str] = None) -> None:
        with self._lock:
            if key:
                self._requests.pop(key, None)
            else:
                self._requests.clear()


# ---------------------------------------------------------------------------
# Health checker
# ---------------------------------------------------------------------------

class HealthChecker:
    """System health monitoring."""

    def __init__(self):
        self._checks: Dict[str, Callable[[], Tuple[bool, str]]] = {}
        self._lock = threading.RLock()

    def register(self, name: str, check: Callable[[], Tuple[bool, str]]) -> None:
        with self._lock:
            self._checks[name] = check

    def unregister(self, name: str) -> None:
        with self._lock:
            self._checks.pop(name, None)

    def check_all(self) -> Dict[str, Any]:
        """Run all health checks."""
        results = {}
        overall = True
        with self._lock:
            checks = dict(self._checks)
        for name, check in checks.items():
            try:
                ok, msg = check()
                results[name] = {"status": "healthy" if ok else "unhealthy", "message": msg}
                if not ok:
                    overall = False
            except Exception as exc:  # noqa: BLE001
                results[name] = {"status": "error", "message": str(exc)}
                overall = False
        return {
            "overall": "healthy" if overall else "unhealthy",
            "checks": results,
            "timestamp": time.monotonic(),
        }

    def check_one(self, name: str) -> Dict[str, Any]:
        with self._lock:
            check = self._checks.get(name)
        if check is None:
            return {"status": "unknown", "message": "check not registered"}
        try:
            ok, msg = check()
            return {"status": "healthy" if ok else "unhealthy", "message": msg}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "message": str(exc)}


# ---------------------------------------------------------------------------
# Recovery manager
# ---------------------------------------------------------------------------

class RecoveryManager:
    """Manage application recovery and state restoration."""

    def __init__(self, state_file: Optional[str] = None):
        self.state_file = state_file
        self._state: Dict[str, Any] = {}
        self._lock = threading.RLock()

    def save_state(self, key: str, value: Any) -> None:
        """Save a piece of state for recovery."""
        with self._lock:
            self._state[key] = value
            if self.state_file:
                self._persist()

    def load_state(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._state.get(key, default)

    def get_all_state(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def clear_state(self) -> None:
        with self._lock:
            self._state.clear()
            if self.state_file and os.path.exists(self.state_file):
                os.remove(self.state_file)

    def _persist(self) -> None:
        if not self.state_file:
            return
        try:
            os.makedirs(os.path.dirname(self.state_file) or ".", exist_ok=True)
            with open(self.state_file, "w") as f:
                json.dump(self._state, f, indent=2, default=str)
        except Exception as exc:  # noqa: BLE001
            logger.error("state persist failed: %s", exc)

    def restore(self) -> bool:
        """Restore state from file."""
        if not self.state_file or not os.path.exists(self.state_file):
            return False
        try:
            with open(self.state_file, "r") as f:
                data = json.load(f)
            with self._lock:
                self._state = data
            logger.info("state restored from %s", self.state_file)
            return True
        except Exception as exc:  # noqa: BLE001
            logger.error("state restore failed: %s", exc)
            return False

    def checkpoint(self, label: str = "") -> str:
        """Create a checkpoint. Returns checkpoint ID."""
        cp_id = str(uuid.uuid4())
        with self._lock:
            self._state[f"_checkpoint_{cp_id}"] = {
                "label": label,
                "timestamp": time.monotonic(),
                "state_snapshot": dict(self._state),
            }
        self._persist()
        return cp_id

    def list_checkpoints(self) -> List[Dict[str, Any]]:
        with self._lock:
            cps = []
            for key, val in self._state.items():
                if key.startswith("_checkpoint_"):
                    cps.append({
                        "id": key.replace("_checkpoint_", ""),
                        "label": val.get("label", ""),
                        "timestamp": val.get("timestamp", 0),
                    })
            return cps


# ---------------------------------------------------------------------------
# Error handler
# ---------------------------------------------------------------------------

class ErrorHandler:
    """Centralized error handling and reporting."""

    def __init__(self, max_errors: int = 10000):
        self.max_errors = max_errors
        self._errors: List[Dict[str, Any]] = []
        self._lock = threading.RLock()
        self._listeners: List[Callable[[Dict[str, Any]], None]] = []

    def report(self, error: Exception, context: str = "", severity: str = "error",
               component: str = "") -> str:
        """Report an error. Returns error ID."""
        error_id = str(uuid.uuid4())
        entry = {
            "error_id": error_id,
            "timestamp": time.monotonic(),
            "type": type(error).__name__,
            "message": str(error),
            "context": context,
            "severity": severity,
            "component": component,
            "traceback": None,
        }
        import traceback
        entry["traceback"] = traceback.format_exc()

        with self._lock:
            self._errors.append(entry)
            if len(self._errors) > self.max_errors:
                self._errors = self._errors[-self.max_errors // 2:]

        for cb in self._listeners:
            try:
                cb(entry)
            except Exception:  # noqa: BLE001
                pass

        logger.error("ERROR [%s] %s: %s (context=%s)", severity, component, error, context)
        return error_id

    def on_error(self, callback: Callable[[Dict[str, Any]], None]) -> None:
        self._listeners.append(callback)

    def get_errors(self, component: Optional[str] = None, severity: Optional[str] = None,
                   limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            results = list(self._errors)
        if component:
            results = [e for e in results if e["component"] == component]
        if severity:
            results = [e for e in results if e["severity"] == severity]
        return results[-limit:]

    def get_error_counts(self) -> Dict[str, int]:
        with self._lock:
            counts = defaultdict(int)
            for e in self._errors:
                counts[e["component"] or "unknown"] += 1
            return dict(counts)

    def clear(self) -> None:
        with self._lock:
            self._errors.clear()


# ---------------------------------------------------------------------------
# Performance monitor
# ---------------------------------------------------------------------------

class PerformanceMonitor:
    """Monitor system performance metrics."""

    def __init__(self, window_size: int = 100):
        self.window_size = window_size
        self._metrics: Dict[str, deque] = defaultdict(lambda: deque(maxlen=window_size))
        self._lock = threading.RLock()

    def record(self, metric_name: str, value: float, timestamp: Optional[float] = None) -> None:
        with self._lock:
            self._metrics[metric_name].append({
                "value": value,
                "timestamp": timestamp or time.monotonic(),
            })

    def get_latest(self, metric_name: str) -> Optional[float]:
        with self._lock:
            q = self._metrics.get(metric_name)
            if q and len(q) > 0:
                return q[-1]["value"]
            return None

    def get_average(self, metric_name: str, last_n: Optional[int] = None) -> Optional[float]:
        with self._lock:
            q = self._metrics.get(metric_name)
            if not q:
                return None
            items = list(q)
            if last_n:
                items = items[-last_n:]
            if not items:
                return None
            return sum(i["value"] for i in items) / len(items)

    def get_max(self, metric_name: str) -> Optional[float]:
        with self._lock:
            q = self._metrics.get(metric_name)
            if not q:
                return None
            return max(i["value"] for i in q)

    def get_min(self, metric_name: str) -> Optional[float]:
        with self._lock:
            q = self._metrics.get(metric_name)
            if not q:
                return None
            return min(i["value"] for i in q)

    def get_all_metrics(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            result = {}
            for name, q in self._metrics.items():
                items = list(q)
                if items:
                    result[name] = {
                        "latest": items[-1]["value"],
                        "average": sum(i["value"] for i in items) / len(items),
                        "min": min(i["value"] for i in items),
                        "max": max(i["value"] for i in items),
                        "count": len(items),
                    }
            return result

    def reset(self, metric_name: Optional[str] = None) -> None:
        with self._lock:
            if metric_name:
                self._metrics.pop(metric_name, None)
            else:
                self._metrics.clear()


# ---------------------------------------------------------------------------
# Security scanner
# ---------------------------------------------------------------------------

class SecurityScanner:
    """Scan for common security issues."""

    def __init__(self):
        self._findings: List[Dict[str, Any]] = []

    def scan_config(self, config_dict: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Scan configuration for security issues."""
        findings = []
        # check for plaintext secrets
        secret_patterns = ["password", "secret", "token", "api_key", "credential"]
        for key, value in config_dict.items():
            key_lower = key.lower()
            if any(p in key_lower for p in secret_patterns):
                if isinstance(value, str) and value and not value.startswith("***"):
                    findings.append({
                        "type": "plaintext_secret",
                        "severity": "high",
                        "key": key,
                        "message": f"Potential secret in plaintext: {key}",
                    })
        # check debug mode
        if config_dict.get("general.debug_mode"):
            findings.append({
                "type": "debug_enabled",
                "severity": "medium",
                "key": "general.debug_mode",
                "message": "Debug mode is enabled in production",
            })
        # check auth
        if not config_dict.get("security.auth_enabled", True):
            findings.append({
                "type": "auth_disabled",
                "severity": "critical",
                "key": "security.auth_enabled",
                "message": "Authentication is disabled",
            })
        self._findings.extend(findings)
        return findings

    def scan_environment(self) -> List[Dict[str, Any]]:
        """Scan environment for security issues."""
        findings = []
        # check for common insecure env vars
        insecure_vars = ["PASSWORD", "SECRET", "TOKEN"]
        for var in os.environ:
            if any(p in var.upper() for p in insecure_vars):
                findings.append({
                    "type": "env_secret",
                    "severity": "medium",
                    "key": var,
                    "message": f"Secret may be exposed in environment: {var}",
                })
        self._findings.extend(findings)
        return findings

    def get_findings(self) -> List[Dict[str, Any]]:
        return list(self._findings)

    def clear(self) -> None:
        self._findings.clear()


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_secret_manager(master_key: Optional[str] = None) -> SecretManager:
    return SecretManager(master_key=master_key)


def create_audit_logger(log_file: Optional[str] = None) -> AuditLogger:
    return AuditLogger(log_file=log_file)


def create_circuit_breaker(name: str = "", **kwargs) -> CircuitBreaker:
    return CircuitBreaker(name=name, **kwargs)


def create_rate_limiter(max_requests: int = 100, window_seconds: float = 60.0) -> RateLimiter:
    return RateLimiter(max_requests=max_requests, window_seconds=window_seconds)


def create_health_checker() -> HealthChecker:
    return HealthChecker()


def create_recovery_manager(state_file: Optional[str] = None) -> RecoveryManager:
    return RecoveryManager(state_file=state_file)


def create_error_handler(max_errors: int = 10000) -> ErrorHandler:
    return ErrorHandler(max_errors=max_errors)


def create_performance_monitor(window_size: int = 100) -> PerformanceMonitor:
    return PerformanceMonitor(window_size=window_size)


def create_security_scanner() -> SecurityScanner:
    return SecurityScanner()


__all__ = [
    "SecretManager", "InputValidator", "AuditLogger",
    "CircuitState", "CircuitBreaker", "RateLimiter",
    "HealthChecker", "RecoveryManager", "ErrorHandler",
    "PerformanceMonitor", "SecurityScanner",
    "create_secret_manager", "create_audit_logger", "create_circuit_breaker",
    "create_rate_limiter", "create_health_checker", "create_recovery_manager",
    "create_error_handler", "create_performance_monitor", "create_security_scanner",
]
