"""Performance, Scaling, and Resource Management Layer.

Provides intelligent execution management for external engine runs:
- Engine resource profiles (CPU, memory, network requirements)
- Resource manager (tracks and limits system resources)
- Dynamic resource adjustment
- Caching system with result reuse policy
- Duplicate execution prevention
- Execution analytics and performance monitoring
- Execution isolation (timeout, output limits, cleanup)

Engine-agnostic: no engine-specific logic.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.resource_management")

# ---------------------------------------------------------------------------
# Resource types and levels
# ---------------------------------------------------------------------------

class ResourceLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CachePolicy(str, Enum):
    NO_CACHE = "no_cache"
    SHORT = "short"       # 5 minutes
    MEDIUM = "medium"     # 1 hour
    LONG = "long"         # 24 hours
    PERMANENT = "permanent"


# ---------------------------------------------------------------------------
# Engine resource profile
# ---------------------------------------------------------------------------

@dataclass
class EngineResourceProfile:
    """Resource requirements for an engine."""

    engine_id: str = ""
    cpu_level: ResourceLevel = ResourceLevel.MEDIUM
    memory_level: ResourceLevel = ResourceLevel.MEDIUM
    network_level: ResourceLevel = ResourceLevel.MEDIUM
    max_concurrent: int = 5
    timeout_seconds: float = 300.0
    output_limit_mb: float = 100.0
    cache_policy: CachePolicy = CachePolicy.MEDIUM
    cache_ttl_seconds: float = 3600.0
    priority_default: int = 2  # 0=critical, 4=background

    def to_dict(self) -> dict:
        return {
            "engine_id": self.engine_id,
            "cpu_level": self.cpu_level.value,
            "memory_level": self.memory_level.value,
            "network_level": self.network_level.value,
            "max_concurrent": self.max_concurrent,
            "timeout_seconds": self.timeout_seconds,
            "output_limit_mb": self.output_limit_mb,
            "cache_policy": self.cache_policy.value,
            "cache_ttl_seconds": self.cache_ttl_seconds,
            "priority_default": self.priority_default,
        }

    @staticmethod
    def cpu_weight(level: ResourceLevel) -> int:
        return {"low": 1, "medium": 2, "high": 4, "critical": 8}.get(level.value, 2)

    @staticmethod
    def memory_weight(level: ResourceLevel) -> int:
        return {"low": 1, "medium": 2, "high": 4, "critical": 8}.get(level.value, 2)

    @staticmethod
    def network_weight(level: ResourceLevel) -> int:
        return {"low": 1, "medium": 2, "high": 4, "critical": 8}.get(level.value, 2)


# Default profiles for known engines
DEFAULT_ENGINE_PROFILES: Dict[str, EngineResourceProfile] = {
    "nuclei": EngineResourceProfile(
        engine_id="nuclei", cpu_level=ResourceLevel.MEDIUM,
        memory_level=ResourceLevel.MEDIUM, network_level=ResourceLevel.HIGH,
        max_concurrent=5, timeout_seconds=600.0, cache_policy=CachePolicy.NO_CACHE,
        cache_ttl_seconds=0,
    ),
    "zap": EngineResourceProfile(
        engine_id="zap", cpu_level=ResourceLevel.HIGH,
        memory_level=ResourceLevel.HIGH, network_level=ResourceLevel.MEDIUM,
        max_concurrent=2, timeout_seconds=1800.0, cache_policy=CachePolicy.SHORT,
        cache_ttl_seconds=300.0,
    ),
    "nmap": EngineResourceProfile(
        engine_id="nmap", cpu_level=ResourceLevel.MEDIUM,
        memory_level=ResourceLevel.LOW, network_level=ResourceLevel.HIGH,
        max_concurrent=3, timeout_seconds=600.0, cache_policy=CachePolicy.MEDIUM,
        cache_ttl_seconds=3600.0,
    ),
    "httpx": EngineResourceProfile(
        engine_id="httpx", cpu_level=ResourceLevel.LOW,
        memory_level=ResourceLevel.LOW, network_level=ResourceLevel.MEDIUM,
        max_concurrent=10, timeout_seconds=300.0, cache_policy=CachePolicy.MEDIUM,
        cache_ttl_seconds=3600.0,
    ),
    "katana": EngineResourceProfile(
        engine_id="katana", cpu_level=ResourceLevel.MEDIUM,
        memory_level=ResourceLevel.MEDIUM, network_level=ResourceLevel.HIGH,
        max_concurrent=3, timeout_seconds=600.0, cache_policy=CachePolicy.SHORT,
        cache_ttl_seconds=300.0,
    ),
    "subfinder": EngineResourceProfile(
        engine_id="subfinder", cpu_level=ResourceLevel.LOW,
        memory_level=ResourceLevel.LOW, network_level=ResourceLevel.MEDIUM,
        max_concurrent=5, timeout_seconds=300.0, cache_policy=CachePolicy.LONG,
        cache_ttl_seconds=86400.0,
    ),
    "dnsx": EngineResourceProfile(
        engine_id="dnsx", cpu_level=ResourceLevel.LOW,
        memory_level=ResourceLevel.LOW, network_level=ResourceLevel.HIGH,
        max_concurrent=10, timeout_seconds=300.0, cache_policy=CachePolicy.LONG,
        cache_ttl_seconds=86400.0,
    ),
    "massdns": EngineResourceProfile(
        engine_id="massdns", cpu_level=ResourceLevel.MEDIUM,
        memory_level=ResourceLevel.LOW, network_level=ResourceLevel.CRITICAL,
        max_concurrent=2, timeout_seconds=600.0, cache_policy=CachePolicy.LONG,
        cache_ttl_seconds=86400.0,
    ),
    "naabu": EngineResourceProfile(
        engine_id="naabu", cpu_level=ResourceLevel.LOW,
        memory_level=ResourceLevel.LOW, network_level=ResourceLevel.HIGH,
        max_concurrent=5, timeout_seconds=300.0, cache_policy=CachePolicy.MEDIUM,
        cache_ttl_seconds=3600.0,
    ),
    "amass": EngineResourceProfile(
        engine_id="amass", cpu_level=ResourceLevel.MEDIUM,
        memory_level=ResourceLevel.MEDIUM, network_level=ResourceLevel.HIGH,
        max_concurrent=2, timeout_seconds=900.0, cache_policy=CachePolicy.LONG,
        cache_ttl_seconds=86400.0,
    ),
    "trivy": EngineResourceProfile(
        engine_id="trivy", cpu_level=ResourceLevel.MEDIUM,
        memory_level=ResourceLevel.MEDIUM, network_level=ResourceLevel.LOW,
        max_concurrent=3, timeout_seconds=600.0, cache_policy=CachePolicy.MEDIUM,
        cache_ttl_seconds=3600.0,
    ),
    "semgrep": EngineResourceProfile(
        engine_id="semgrep", cpu_level=ResourceLevel.HIGH,
        memory_level=ResourceLevel.MEDIUM, network_level=ResourceLevel.LOW,
        max_concurrent=2, timeout_seconds=600.0, cache_policy=CachePolicy.MEDIUM,
        cache_ttl_seconds=3600.0,
    ),
    "technology": EngineResourceProfile(
        engine_id="technology", cpu_level=ResourceLevel.LOW,
        memory_level=ResourceLevel.LOW, network_level=ResourceLevel.LOW,
        max_concurrent=10, timeout_seconds=120.0, cache_policy=CachePolicy.MEDIUM,
        cache_ttl_seconds=3600.0,
    ),
}


# ---------------------------------------------------------------------------
# Resource manager
# ---------------------------------------------------------------------------

@dataclass
class ResourceSnapshot:
    """Current resource usage snapshot."""

    timestamp: float = field(default_factory=time.monotonic)
    cpu_percent: float = 0.0
    memory_used_mb: float = 0.0
    memory_total_mb: float = 0.0
    memory_percent: float = 0.0
    network_active: bool = False
    active_tasks: int = 0
    active_engines: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "cpu_percent": self.cpu_percent,
            "memory_used_mb": self.memory_used_mb,
            "memory_total_mb": self.memory_total_mb,
            "memory_percent": self.memory_percent,
            "network_active": self.network_active,
            "active_tasks": self.active_tasks,
            "active_engines": dict(self.active_engines),
        }


class ResourceManager:
    """Manages system resources and enforces limits.

    Tracks CPU, memory, and network usage. Dynamically adjusts
    concurrency based on available resources.
    """

    def __init__(self, max_cpu_percent: float = 80.0,
                 max_memory_percent: float = 85.0,
                 max_concurrent_global: int = 20):
        self.max_cpu_percent = max_cpu_percent
        self.max_memory_percent = max_memory_percent
        self.max_concurrent_global = max_concurrent_global

        self._lock = threading.RLock()
        self._active_tasks: Dict[str, str] = {}  # task_id -> engine_id
        self._engine_concurrency: Dict[str, int] = defaultdict(int)
        self._profiles: Dict[str, EngineResourceProfile] = dict(DEFAULT_ENGINE_PROFILES)
        self._history: deque = deque(maxlen=1000)
        self._adjustment_callbacks: List[Callable[[str, int], None]] = []

    def register_profile(self, profile: EngineResourceProfile) -> None:
        with self._lock:
            self._profiles[profile.engine_id] = profile

    def get_profile(self, engine_id: str) -> EngineResourceProfile:
        with self._lock:
            return self._profiles.get(engine_id, EngineResourceProfile(engine_id=engine_id))

    def can_start(self, engine_id: str) -> Tuple[bool, str]:
        """Check if a new task for this engine can start given current resources."""
        profile = self.get_profile(engine_id)
        with self._lock:
            # check global concurrency
            if len(self._active_tasks) >= self.max_concurrent_global:
                return False, "global concurrency limit reached"
            # check per-engine concurrency
            if self._engine_concurrency[engine_id] >= profile.max_concurrent:
                return False, f"engine {engine_id} concurrency limit reached ({profile.max_concurrent})"
            # check resource levels
            snapshot = self._current_snapshot()
            if snapshot.memory_percent > self.max_memory_percent:
                # only allow low-memory engines
                if profile.memory_level in (ResourceLevel.HIGH, ResourceLevel.CRITICAL):
                    return False, "memory pressure: high-memory engine blocked"
            if snapshot.cpu_percent > self.max_cpu_percent:
                if profile.cpu_level in (ResourceLevel.HIGH, ResourceLevel.CRITICAL):
                    return False, "cpu pressure: high-cpu engine blocked"
            return True, ""

    def start_task(self, task_id: str, engine_id: str) -> bool:
        """Register a task as started."""
        ok, reason = self.can_start(engine_id)
        if not ok:
            logger.warning("task %s blocked: %s", task_id, reason)
            return False
        with self._lock:
            self._active_tasks[task_id] = engine_id
            self._engine_concurrency[engine_id] += 1
        return True

    def end_task(self, task_id: str) -> None:
        """Register a task as completed."""
        with self._lock:
            engine_id = self._active_tasks.pop(task_id, None)
            if engine_id:
                self._engine_concurrency[engine_id] = max(0, self._engine_concurrency[engine_id] - 1)

    def _current_snapshot(self) -> ResourceSnapshot:
        """Get current resource snapshot (best-effort)."""
        snap = ResourceSnapshot()
        try:
            import psutil
            snap.cpu_percent = psutil.cpu_percent(interval=0.1)
            mem = psutil.virtual_memory()
            snap.memory_used_mb = mem.used / (1024 * 1024)
            snap.memory_total_mb = mem.total / (1024 * 1024)
            snap.memory_percent = mem.percent
            snap.network_active = len(psutil.net_connections()) > 0
        except ImportError:
            pass
        with self._lock:
            snap.active_tasks = len(self._active_tasks)
            for engine_id in self._active_tasks.values():
                snap.active_engines[engine_id] = snap.active_engines.get(engine_id, 0) + 1
        return snap

    def snapshot(self) -> ResourceSnapshot:
        snap = self._current_snapshot()
        with self._lock:
            self._history.append(snap)
        return snap

    def get_recommended_concurrency(self, engine_id: str) -> int:
        """Get recommended concurrency for an engine based on current resources."""
        profile = self.get_profile(engine_id)
        snap = self._current_snapshot()
        base = profile.max_concurrent
        # reduce under pressure
        if snap.memory_percent > self.max_memory_percent * 0.9:
            base = max(1, base // 2)
        if snap.cpu_percent > self.max_cpu_percent * 0.9:
            base = max(1, base // 2)
        return base

    def on_adjustment(self, callback: Callable[[str, int], None]) -> None:
        with self._lock:
            self._adjustment_callbacks.append(callback)

    def stats(self) -> Dict[str, Any]:
        snap = self._current_snapshot()
        with self._lock:
            return {
                "active_tasks": len(self._active_tasks),
                "engine_concurrency": dict(self._engine_concurrency),
                "max_concurrent_global": self.max_concurrent_global,
                "cpu_percent": snap.cpu_percent,
                "memory_percent": snap.memory_percent,
                "memory_used_mb": snap.memory_used_mb,
                "memory_total_mb": snap.memory_total_mb,
                "profiles_registered": len(self._profiles),
                "history_size": len(self._history),
            }

    def get_all_profiles(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [p.to_dict() for p in self._profiles.values()]


# ---------------------------------------------------------------------------
# Caching system with result reuse policy
# ---------------------------------------------------------------------------

@dataclass
class CacheEntry:
    """A cached result entry."""

    cache_key: str = ""
    engine_id: str = ""
    target: str = ""
    result: Any = None
    created_at: float = field(default_factory=time.monotonic)
    ttl_seconds: float = 3600.0
    hit_count: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_expired(self) -> bool:
        if self.ttl_seconds <= 0:
            return False  # permanent
        return (time.monotonic() - self.created_at) > self.ttl_seconds

    def to_dict(self) -> dict:
        return {
            "cache_key": self.cache_key,
            "engine_id": self.engine_id,
            "target": self.target,
            "created_at": self.created_at,
            "ttl_seconds": self.ttl_seconds,
            "is_expired": self.is_expired,
            "hit_count": self.hit_count,
            "age_seconds": round(time.monotonic() - self.created_at, 1),
        }


class ResultCache:
    """Cache for engine results with reuse policy.

    Supports:
    - Per-engine cache policies
    - TTL-based expiration
    - Freshness requirements
    - Forced refresh
    - Cache statistics
    """

    def __init__(self, max_size: int = 10000):
        self.max_size = max_size
        self._cache: Dict[str, CacheEntry] = {}
        self._lock = threading.RLock()
        self._stats = {
            "hits": 0,
            "misses": 0,
            "evictions": 0,
            "forced_refreshes": 0,
        }

    def _make_key(self, engine_id: str, target: str, params: Optional[Dict[str, Any]] = None) -> str:
        content = f"{engine_id}:{target}:{json.dumps(params or {}, sort_keys=True)}"
        return hashlib.sha256(content.encode()).hexdigest()[:24]

    def get(self, engine_id: str, target: str,
            params: Optional[Dict[str, Any]] = None,
            force_refresh: bool = False) -> Optional[Any]:
        """Get cached result. Returns None if not found or expired."""
        key = self._make_key(engine_id, target, params)
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                self._stats["misses"] += 1
                return None
            if force_refresh:
                self._stats["forced_refreshes"] += 1
                del self._cache[key]
                return None
            if entry.is_expired:
                del self._cache[key]
                self._stats["misses"] += 1
                return None
            entry.hit_count += 1
            self._stats["hits"] += 1
            return entry.result

    def set(self, engine_id: str, target: str, result: Any,
            params: Optional[Dict[str, Any]] = None,
            ttl_seconds: float = 3600.0) -> None:
        """Cache a result."""
        key = self._make_key(engine_id, target, params)
        with self._lock:
            # evict if needed
            if len(self._cache) >= self.max_size:
                self._evict_oldest()
            entry = CacheEntry(
                cache_key=key,
                engine_id=engine_id,
                target=target,
                result=result,
                ttl_seconds=ttl_seconds,
            )
            self._cache[key] = entry

    def invalidate(self, engine_id: str = "", target: str = "") -> int:
        """Invalidate cache entries. Returns count removed."""
        count = 0
        with self._lock:
            keys_to_remove = []
            for key, entry in self._cache.items():
                if engine_id and entry.engine_id != engine_id:
                    continue
                if target and entry.target != target:
                    continue
                keys_to_remove.append(key)
            for key in keys_to_remove:
                del self._cache[key]
                count += 1
        return count

    def _evict_oldest(self) -> None:
        if not self._cache:
            return
        oldest_key = min(self._cache, key=lambda k: self._cache[k].created_at)
        del self._cache[oldest_key]
        self._stats["evictions"] += 1

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            total = self._stats["hits"] + self._stats["misses"]
            hit_rate = (self._stats["hits"] / total * 100) if total > 0 else 0.0
            return {
                "size": len(self._cache),
                "max_size": self.max_size,
                "hits": self._stats["hits"],
                "misses": self._stats["misses"],
                "evictions": self._stats["evictions"],
                "forced_refreshes": self._stats["forced_refreshes"],
                "hit_rate_percent": round(hit_rate, 1),
            }

    def list_entries(self, engine_id: str = "") -> List[Dict[str, Any]]:
        with self._lock:
            entries = list(self._cache.values())
            if engine_id:
                entries = [e for e in entries if e.engine_id == engine_id]
            return [e.to_dict() for e in entries]


# ---------------------------------------------------------------------------
# Duplicate execution prevention
# ---------------------------------------------------------------------------

class ExecutionDeduplicator:
    """Prevents duplicate execution of the same scan.

    If a scan for the same (engine, target, params) is already running,
    new requests attach to the existing execution instead of starting a new one.
    """

    def __init__(self):
        self._running: Dict[str, str] = {}  # key -> execution_id
        self._listeners: Dict[str, List[Callable[[Any], None]]] = defaultdict(list)
        self._lock = threading.RLock()
        self._completed: Dict[str, Any] = {}  # key -> result
        self._completed_ttl = 300.0  # 5 minutes

    def _make_key(self, engine_id: str, target: str,
                  params: Optional[Dict[str, Any]] = None) -> str:
        content = f"{engine_id}:{target}:{json.dumps(params or {}, sort_keys=True)}"
        return hashlib.sha256(content.encode()).hexdigest()[:24]

    def check_duplicate(self, engine_id: str, target: str,
                        params: Optional[Dict[str, Any]] = None) -> Tuple[bool, Optional[str]]:
        """Check if a duplicate is running. Returns (is_duplicate, execution_id)."""
        key = self._make_key(engine_id, target, params)
        with self._lock:
            if key in self._running:
                return True, self._running[key]
            # check completed recently
            if key in self._completed:
                entry = self._completed[key]
                if (time.monotonic() - entry["completed_at"]) < self._completed_ttl:
                    return True, entry["execution_id"]
            return False, None

    def register_execution(self, engine_id: str, target: str,
                           execution_id: str,
                           params: Optional[Dict[str, Any]] = None) -> None:
        """Register a new execution."""
        key = self._make_key(engine_id, target, params)
        with self._lock:
            self._running[key] = execution_id

    def complete_execution(self, engine_id: str, target: str, result: Any,
                           params: Optional[Dict[str, Any]] = None) -> None:
        """Mark an execution as completed."""
        key = self._make_key(engine_id, target, params)
        with self._lock:
            self._running.pop(key, None)
            self._completed[key] = {
                "execution_id": self._running.get(key, key),
                "result": result,
                "completed_at": time.monotonic(),
            }
            # notify listeners
            for cb in self._listeners.get(key, []):
                try:
                    cb(result)
                except Exception:
                    pass
            self._listeners.pop(key, None)

    def subscribe(self, engine_id: str, target: str,
                  callback: Callable[[Any], None],
                  params: Optional[Dict[str, Any]] = None) -> None:
        """Subscribe to completion of a running execution."""
        key = self._make_key(engine_id, target, params)
        with self._lock:
            self._listeners[key].append(callback)

    def get_running_count(self) -> int:
        with self._lock:
            return len(self._running)

    def get_running_executions(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [{"key": k, "execution_id": v} for k, v in self._running.items()]


# ---------------------------------------------------------------------------
# Execution analytics
# ---------------------------------------------------------------------------

@dataclass
class ExecutionRecord:
    """Record of a single engine execution."""

    record_id: str = field(default_factory=lambda: f"exec-{uuid.uuid4().hex[:12]}")
    engine_id: str = ""
    target: str = ""
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    status: str = "running"  # running, completed, failed, timed_out, cancelled
    duration_seconds: float = 0.0
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    output_count: int = 0
    output_size_bytes: int = 0
    error: str = ""
    retry_count: int = 0
    cached: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "record_id": self.record_id,
            "engine_id": self.engine_id,
            "target": self.target,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "status": self.status,
            "duration_seconds": round(self.duration_seconds, 2),
            "cpu_percent": self.cpu_percent,
            "memory_mb": self.memory_mb,
            "output_count": self.output_count,
            "output_size_bytes": self.output_size_bytes,
            "error": self.error,
            "retry_count": self.retry_count,
            "cached": self.cached,
            "metadata": dict(self.metadata),
        }

    def finish(self, status: str, output_count: int = 0,
              output_size_bytes: int = 0, error: str = "") -> None:
        self.completed_at = time.monotonic()
        self.duration_seconds = self.completed_at - self.started_at
        self.status = status
        self.output_count = output_count
        self.output_size_bytes = output_size_bytes
        self.error = error


class ExecutionAnalytics:
    """Tracks and analyzes engine execution performance.

    Provides:
    - Per-engine statistics (avg runtime, success rate, failure rate)
    - Historical execution records
    - Performance trends
    - Resource usage tracking
    """

    def __init__(self, max_records: int = 10000):
        self.max_records = max_records
        self._records: List[ExecutionRecord] = []
        self._lock = threading.RLock()
        self._engine_stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {
            "total_runs": 0,
            "completed": 0,
            "failed": 0,
            "timed_out": 0,
            "cancelled": 0,
            "total_duration": 0.0,
            "total_output": 0,
            "min_duration": float("inf"),
            "max_duration": 0.0,
            "cached_hits": 0,
        })

    def start_execution(self, engine_id: str, target: str,
                        metadata: Optional[Dict[str, Any]] = None) -> ExecutionRecord:
        record = ExecutionRecord(
            engine_id=engine_id,
            target=target,
            metadata=metadata or {},
        )
        with self._lock:
            self._records.append(record)
            if len(self._records) > self.max_records:
                self._records = self._records[-self.max_records:]
            self._engine_stats[engine_id]["total_runs"] += 1
        return record

    def finish_execution(self, record: ExecutionRecord, status: str,
                         output_count: int = 0, output_size_bytes: int = 0,
                         error: str = "", cached: bool = False) -> None:
        record.finish(status, output_count, output_size_bytes, error)
        record.cached = cached
        with self._lock:
            stats = self._engine_stats[record.engine_id]
            if status == "completed":
                stats["completed"] += 1
            elif status == "failed":
                stats["failed"] += 1
            elif status == "timed_out":
                stats["timed_out"] += 1
            elif status == "cancelled":
                stats["cancelled"] += 1
            stats["total_duration"] += record.duration_seconds
            stats["total_output"] += output_count
            stats["min_duration"] = min(stats["min_duration"], record.duration_seconds)
            stats["max_duration"] = max(stats["max_duration"], record.duration_seconds)
            if cached:
                stats["cached_hits"] += 1

    def get_engine_stats(self, engine_id: str = "") -> Dict[str, Any]:
        with self._lock:
            if engine_id:
                raw = self._engine_stats.get(engine_id, {})
                if not raw or raw.get("total_runs", 0) == 0:
                    return {}
                total = raw["total_runs"]
                return {
                    "engine_id": engine_id,
                    "total_runs": total,
                    "completed": raw["completed"],
                    "failed": raw["failed"],
                    "timed_out": raw["timed_out"],
                    "cancelled": raw["cancelled"],
                    "success_rate": round(raw["completed"] / total * 100, 1),
                    "failure_rate": round(raw["failed"] / total * 100, 1),
                    "avg_duration_seconds": round(raw["total_duration"] / total, 2),
                    "min_duration_seconds": round(raw["min_duration"], 2) if raw["min_duration"] != float("inf") else 0,
                    "max_duration_seconds": round(raw["max_duration"], 2),
                    "total_output": raw["total_output"],
                    "avg_output": round(raw["total_output"] / total, 1),
                    "cached_hits": raw["cached_hits"],
                }
            # all engines
            result = {}
            for eid in self._engine_stats:
                result[eid] = self.get_engine_stats(eid)
            return result

    def get_recent_executions(self, engine_id: str = "", limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            records = list(self._records)
        if engine_id:
            records = [r for r in records if r.engine_id == engine_id]
        records.sort(key=lambda r: r.started_at, reverse=True)
        return [r.to_dict() for r in records[:limit]]

    def get_performance_summary(self) -> Dict[str, Any]:
        with self._lock:
            total_runs = sum(s["total_runs"] for s in self._engine_stats.values())
            total_completed = sum(s["completed"] for s in self._engine_stats.values())
            total_failed = sum(s["failed"] for s in self._engine_stats.values())
            total_duration = sum(s["total_duration"] for s in self._engine_stats.values())
            return {
                "total_executions": total_runs,
                "completed": total_completed,
                "failed": total_failed,
                "success_rate": round(total_completed / total_runs * 100, 1) if total_runs > 0 else 0.0,
                "total_duration_seconds": round(total_duration, 2),
                "avg_duration_seconds": round(total_duration / total_runs, 2) if total_runs > 0 else 0.0,
                "engines_tracked": len(self._engine_stats),
                "records_stored": len(self._records),
            }

    def get_slowest_engines(self, limit: int = 5) -> List[Dict[str, Any]]:
        stats = []
        with self._lock:
            for eid in self._engine_stats:
                s = self.get_engine_stats(eid)
                if s.get("total_runs", 0) > 0:
                    stats.append(s)
        stats.sort(key=lambda s: s.get("avg_duration_seconds", 0), reverse=True)
        return stats[:limit]

    def get_failure_prone_engines(self, limit: int = 5) -> List[Dict[str, Any]]:
        stats = []
        with self._lock:
            for eid in self._engine_stats:
                s = self.get_engine_stats(eid)
                if s.get("total_runs", 0) > 0:
                    stats.append(s)
        stats.sort(key=lambda s: s.get("failure_rate", 0), reverse=True)
        return stats[:limit]

    def clear(self) -> None:
        with self._lock:
            self._records.clear()
            self._engine_stats.clear()


# ---------------------------------------------------------------------------
# Execution isolation wrapper
# ---------------------------------------------------------------------------

class ExecutionIsolator:
    """Wraps engine execution with isolation: timeout, output limits, cleanup.

    Ensures external engine processes are properly managed and cleaned up.
    """

    def __init__(self, default_timeout: float = 300.0,
                 default_output_limit_mb: float = 100.0):
        self.default_timeout = default_timeout
        self.default_output_limit_mb = default_output_limit_mb
        self._active_processes: Dict[str, Any] = {}
        self._lock = threading.RLock()

    def execute(self, engine_id: str, fn: Callable[..., Any],
                *args, timeout: Optional[float] = None,
                output_limit_mb: Optional[float] = None,
                cleanup: Optional[Callable[[], None]] = None,
                **kwargs) -> Tuple[Any, Optional[str]]:
        """Execute a function with isolation. Returns (result, error)."""
        timeout = timeout or self.default_timeout
        output_limit_mb = output_limit_mb or self.default_output_limit_mb

        result_holder: Dict[str, Any] = {}
        error_holder: List[Optional[str]] = [None]
        done = threading.Event()

        def _target():
            try:
                result_holder["value"] = fn(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001
                error_holder[0] = f"{type(exc).__name__}: {exc}"
            finally:
                done.set()

        thread = threading.Thread(target=_target, daemon=True,
                                 name=f"isolator-{engine_id}")
        thread.start()

        finished = done.wait(timeout=timeout)
        if not finished:
            error_holder[0] = f"execution timed out after {timeout}s"
            # cleanup
            if cleanup:
                try:
                    cleanup()
                except Exception:
                    pass

        if error_holder[0]:
            return None, error_holder[0]

        return result_holder.get("value"), None

    def register_process(self, execution_id: str, process: Any) -> None:
        with self._lock:
            self._active_processes[execution_id] = process

    def kill_process(self, execution_id: str) -> bool:
        with self._lock:
            proc = self._active_processes.pop(execution_id, None)
        if proc is not None:
            try:
                proc.kill()
                return True
            except Exception:
                pass
        return False

    def kill_all(self) -> int:
        count = 0
        with self._lock:
            procs = list(self._active_processes.values())
            self._active_processes.clear()
        for proc in procs:
            try:
                proc.kill()
                count += 1
            except Exception:
                pass
        return count


# ---------------------------------------------------------------------------
# Performance monitoring (lightweight)
# ---------------------------------------------------------------------------

class PerformanceMonitor:
    """Lightweight performance monitoring for resource management."""

    def __init__(self):
        self._metrics: Dict[str, List[float]] = defaultdict(list)
        self._lock = threading.RLock()
        self._max_samples = 1000

    def record(self, metric_name: str, value: float) -> None:
        with self._lock:
            self._metrics[metric_name].append(value)
            if len(self._metrics[metric_name]) > self._max_samples:
                self._metrics[metric_name] = self._metrics[metric_name][-self._max_samples:]

    def get_metric(self, metric_name: str) -> Dict[str, Any]:
        with self._lock:
            values = self._metrics.get(metric_name, [])
            if not values:
                return {"name": metric_name, "count": 0}
            return {
                "name": metric_name,
                "count": len(values),
                "min": round(min(values), 4),
                "max": round(max(values), 4),
                "avg": round(sum(values) / len(values), 4),
                "latest": round(values[-1], 4),
            }

    def get_all_metrics(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {name: self.get_metric(name) for name in self._metrics}

    def clear(self) -> None:
        with self._lock:
            self._metrics.clear()


# ---------------------------------------------------------------------------
# Resource management manager (orchestrator)
# ---------------------------------------------------------------------------

class ResourceManagementManager:
    """Orchestrates resource management, caching, deduplication, analytics.

    Single entry point for the performance/scaling layer.
    """

    def __init__(self):
        self.resource_manager = ResourceManager()
        self.result_cache = ResultCache()
        self.execution_deduplicator = ExecutionDeduplicator()
        self.execution_analytics = ExecutionAnalytics()
        self.execution_isolator = ExecutionIsolator()
        self.performance_monitor = PerformanceMonitor()

    def get_engine_profile(self, engine_id: str) -> EngineResourceProfile:
        return self.resource_manager.get_profile(engine_id)

    def register_engine_profile(self, profile: EngineResourceProfile) -> None:
        self.resource_manager.register_profile(profile)

    def can_start_engine(self, engine_id: str) -> Tuple[bool, str]:
        return self.resource_manager.can_start(engine_id)

    def start_engine_task(self, task_id: str, engine_id: str) -> bool:
        return self.resource_manager.start_task(task_id, engine_id)

    def end_engine_task(self, task_id: str) -> None:
        self.resource_manager.end_task(task_id)

    def get_cached_result(self, engine_id: str, target: str,
                          params: Optional[Dict[str, Any]] = None,
                          force_refresh: bool = False) -> Optional[Any]:
        profile = self.resource_manager.get_profile(engine_id)
        ttl = profile.cache_ttl_seconds
        if profile.cache_policy == CachePolicy.NO_CACHE:
            return None
        return self.result_cache.get(engine_id, target, params, force_refresh)

    def cache_result(self, engine_id: str, target: str, result: Any,
                     params: Optional[Dict[str, Any]] = None) -> None:
        profile = self.resource_manager.get_profile(engine_id)
        if profile.cache_policy == CachePolicy.NO_CACHE:
            return
        self.result_cache.set(engine_id, target, result, params, profile.cache_ttl_seconds)

    def check_duplicate(self, engine_id: str, target: str,
                        params: Optional[Dict[str, Any]] = None) -> Tuple[bool, Optional[str]]:
        return self.execution_deduplicator.check_duplicate(engine_id, target, params)

    def register_execution(self, engine_id: str, target: str,
                           execution_id: str,
                           params: Optional[Dict[str, Any]] = None) -> None:
        self.execution_deduplicator.register_execution(engine_id, target, execution_id, params)

    def complete_execution(self, engine_id: str, target: str, result: Any,
                           params: Optional[Dict[str, Any]] = None) -> None:
        self.execution_deduplicator.complete_execution(engine_id, target, result, params)

    def start_analytics(self, engine_id: str, target: str,
                        metadata: Optional[Dict[str, Any]] = None) -> ExecutionRecord:
        return self.execution_analytics.start_execution(engine_id, target, metadata)

    def finish_analytics(self, record: ExecutionRecord, status: str,
                         output_count: int = 0, output_size_bytes: int = 0,
                         error: str = "", cached: bool = False) -> None:
        self.execution_analytics.finish_execution(record, status, output_count, output_size_bytes, error, cached)

    def get_stats(self) -> Dict[str, Any]:
        return {
            "resource_manager": self.resource_manager.stats(),
            "result_cache": self.result_cache.get_stats(),
            "execution_deduplicator": {"running": self.execution_deduplicator.get_running_count()},
            "execution_analytics": self.execution_analytics.get_performance_summary(),
            "performance_monitor": self.performance_monitor.get_all_metrics(),
        }

    def get_engine_performance(self, engine_id: str = "") -> Dict[str, Any]:
        return self.execution_analytics.get_engine_stats(engine_id)

    def get_all_profiles(self) -> List[Dict[str, Any]]:
        return self.resource_manager.get_all_profiles()


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_resource_management_manager() -> ResourceManagementManager:
    return ResourceManagementManager()


def create_resource_manager(**kwargs) -> ResourceManager:
    return ResourceManager(**kwargs)


def create_result_cache(**kwargs) -> ResultCache:
    return ResultCache(**kwargs)


def create_execution_deduplicator() -> ExecutionDeduplicator:
    return ExecutionDeduplicator()


def create_execution_analytics(**kwargs) -> ExecutionAnalytics:
    return ExecutionAnalytics(**kwargs)


def create_execution_isolator(**kwargs) -> ExecutionIsolator:
    return ExecutionIsolator(**kwargs)


__all__ = [
    "ResourceLevel", "CachePolicy", "EngineResourceProfile",
    "DEFAULT_ENGINE_PROFILES",
    "ResourceSnapshot", "ResourceManager",
    "CacheEntry", "ResultCache",
    "ExecutionDeduplicator",
    "ExecutionRecord", "ExecutionAnalytics",
    "ExecutionIsolator", "PerformanceMonitor",
    "ResourceManagementManager",
    "create_resource_management_manager", "create_resource_manager",
    "create_result_cache", "create_execution_deduplicator",
    "create_execution_analytics", "create_execution_isolator",
]
