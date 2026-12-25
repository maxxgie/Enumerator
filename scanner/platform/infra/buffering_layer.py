"""Buffering layer."""

from __future__ import annotations
import json, logging, sqlite3, threading, time, uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Optional

logger = logging.getLogger('enumerator.infra.buffering_layer')

class QueueStatus(str, Enum):
    PENDING = 'PENDING'
    PROCESSING = 'PROCESSING'
    COMPLETED = 'COMPLETED'
    FAILED = 'FAILED'
    RETRY_PENDING = 'RETRY_PENDING'

class QueuePriority(int, Enum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3

class BackpressureLevel(str, Enum):
    NORMAL = 'NORMAL'
    WARNING = 'WARNING'
    CRITICAL = 'CRITICAL'

QUEUE_ENGINE_RESULTS = 'engine_results'
QUEUE_ASSET_INTELLIGENCE = 'asset_intelligence'
QUEUE_ENDPOINTS = 'endpoints'
QUEUE_FINDINGS = 'findings'
QUEUE_STORAGE = 'storage'
QUEUE_DEFAULT = 'default'

@dataclass
class QueueItem:
    id: str = field(default_factory=lambda: 'qi-' + uuid.uuid4().hex[:16])
    event_type: str = ''
    source_component: str = ''
    execution_id: Optional[str] = None
    payload: Any = None
    priority: int = QueuePriority.MEDIUM.value
    status: str = QueueStatus.PENDING.value
    attempts: int = 0
    max_attempts: int = 3
    error_message: Optional[str] = None
    created_at: float = field(default_factory=time.monotonic)
    processed_at: Optional[float] = None
    idempotency_key: Optional[str] = None
    batch_id: Optional[str] = None
    queue_name: str = QUEUE_DEFAULT
    metadata: dict = field(default_factory=dict)

    def to_dict(self):
        return {'id': self.id, 'event_type': self.event_type,
                'source_component': self.source_component,
                'execution_id': self.execution_id, 'payload': self.payload,
                'priority': self.priority, 'status': self.status,
                'attempts': self.attempts, 'max_attempts': self.max_attempts,
                'error_message': self.error_message, 'created_at': self.created_at,
                'processed_at': self.processed_at, 'idempotency_key': self.idempotency_key,
                'batch_id': self.batch_id, 'queue_name': self.queue_name,
                'metadata': self.metadata}


class PersistentBufferQueue:
    def __init__(self, db_path=':memory:', max_size=0, max_attempts=3, retry_delay=1.0):
        self.db_path = db_path
        self.max_size = max_size
        self.max_attempts = max_attempts
        self.retry_delay = retry_delay
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute('PRAGMA journal_mode=WAL')
        self._conn.execute('PRAGMA synchronous=NORMAL')
        self._init_tables()

    def _init_tables(self):
        self._conn.execute("""CREATE TABLE IF NOT EXISTS buffer_queue (
            id TEXT PRIMARY KEY, event_type TEXT NOT NULL,
            source_component TEXT NOT NULL DEFAULT '',
            execution_id TEXT, payload TEXT, priority INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL DEFAULT "PENDING", attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 3, error_message TEXT,
            created_at REAL NOT NULL, processed_at REAL, idempotency_key TEXT,
            batch_id TEXT, queue_name TEXT NOT NULL DEFAULT "default", metadata TEXT
        )""")
        self._conn.execute('CREATE INDEX IF NOT EXISTS idx_bq_status ON buffer_queue(status)')
        self._conn.execute('CREATE INDEX IF NOT EXISTS idx_bq_priority ON buffer_queue(priority DESC, created_at ASC)')
        self._conn.execute('CREATE INDEX IF NOT EXISTS idx_bq_queue ON buffer_queue(queue_name, status)')
        self._conn.execute('CREATE INDEX IF NOT EXISTS idx_bq_idempotency ON buffer_queue(idempotency_key)')
        self._conn.commit()

    def enqueue(self, item):
        with self._lock:
            if item.idempotency_key:
                existing = self._conn.execute("SELECT id FROM buffer_queue WHERE idempotency_key = ?", (item.idempotency_key,)).fetchone()
                if existing:
                    return existing[0]
            if self.max_size > 0:
                count = self._conn.execute("SELECT COUNT(*) FROM buffer_queue WHERE status IN ('PENDING','PROCESSING','RETRY_PENDING')").fetchone()[0]
                if count >= self.max_size:
                    raise RuntimeError("Buffer queue full")
            self._conn.execute(
                "INSERT INTO buffer_queue (id, event_type, source_component, execution_id, payload, priority, status, attempts, max_attempts, error_message, created_at, processed_at, idempotency_key, batch_id, queue_name, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (item.id, item.event_type, item.source_component, item.execution_id,
                 json.dumps(item.payload) if item.payload is not None else None,
                 item.priority, item.status, item.attempts, item.max_attempts,
                 item.error_message, item.created_at, item.processed_at,
                 item.idempotency_key, item.batch_id, item.queue_name,
                 json.dumps(item.metadata) if item.metadata else None)
            )
            self._conn.commit()
            return item.id

    def dequeue(self, queue_name=None, limit=1, worker_id=''):
        with self._lock:
            query = "SELECT id FROM buffer_queue WHERE status IN ('PENDING', 'RETRY_PENDING')"
            params = []
            if queue_name:
                query += ' AND queue_name = ?'
                params.append(queue_name)
            now = time.monotonic()
            query += " AND (status = 'PENDING' OR (status = 'RETRY_PENDING' AND created_at <= ?))"
            params.append(now - 1.0)
            query += ' ORDER BY priority DESC, created_at ASC LIMIT ?'
            params.append(limit)
            rows = self._conn.execute(query, params).fetchall()
            item_ids = [r[0] for r in rows]
            if not item_ids:
                return []
            placeholders = ','.join('?' for _ in item_ids)
            self._conn.execute('UPDATE buffer_queue SET status = ? WHERE id IN (%s)' % placeholders, ['PROCESSING'] + item_ids)
            self._conn.commit()
            items = []
            for iid in item_ids:
                row = self._conn.execute('SELECT * FROM buffer_queue WHERE id = ?', (iid,)).fetchone()
                if row:
                    items.append(self._row_to_item(row))
            return items

    def acknowledge(self, item_id):
        with self._lock:
            self._conn.execute('UPDATE buffer_queue SET status = ?, processed_at = ? WHERE id = ?', ('COMPLETED', time.monotonic(), item_id))
            self._conn.commit()

    def fail(self, item_id, error, retry=True):
        with self._lock:
            row = self._conn.execute('SELECT attempts, max_attempts FROM buffer_queue WHERE id = ?', (item_id,)).fetchone()
            if not row:
                return
            attempts, max_attempts = row
            attempts += 1
            if retry and attempts < max_attempts:
                self._conn.execute('UPDATE buffer_queue SET status = ?, attempts = ?, error_message = ? WHERE id = ?', ('RETRY_PENDING', attempts, error, item_id))
            else:
                self._conn.execute('UPDATE buffer_queue SET status = ?, attempts = ?, error_message = ?, processed_at = ? WHERE id = ?', ('FAILED', attempts, error, time.monotonic(), item_id))
            self._conn.commit()

    def _row_to_item(self, row):
        item = QueueItem()
        item.id = row[0]; item.event_type = row[1]; item.source_component = row[2] or ''
        item.execution_id = row[3]; item.payload = json.loads(row[4]) if row[4] else None
        item.priority = row[5]; item.status = row[6]; item.attempts = row[7]
        item.max_attempts = row[8]; item.error_message = row[9]; item.created_at = row[10]
        item.processed_at = row[11]; item.idempotency_key = row[12]; item.batch_id = row[13]
        item.queue_name = row[14] or QUEUE_DEFAULT; item.metadata = json.loads(row[15]) if row[15] else {}
        return item

    def get_stats(self, queue_name=None):
        with self._lock:
            base = 'FROM buffer_queue'; params = []
            if queue_name:
                base += ' WHERE queue_name = ?'; params.append(queue_name)
            total = self._conn.execute('SELECT COUNT(*) ' + base, params).fetchone()[0]
            pending = self._conn.execute('SELECT COUNT(*) ' + base + (' AND' if queue_name else ' WHERE') + " status IN ('PENDING','RETRY_PENDING')", params).fetchone()[0]
            processing = self._conn.execute('SELECT COUNT(*) ' + base + (' AND' if queue_name else ' WHERE') + " status = 'PROCESSING'", params).fetchone()[0]
            completed = self._conn.execute('SELECT COUNT(*) ' + base + (' AND' if queue_name else ' WHERE') + " status = 'COMPLETED'", params).fetchone()[0]
            failed = self._conn.execute('SELECT COUNT(*) ' + base + (' AND' if queue_name else ' WHERE') + " status = 'FAILED'", params).fetchone()[0]
            return {'total': total, 'pending': pending, 'processing': processing, 'completed': completed, 'failed': failed}

    def recover_orphaned(self):
        with self._lock:
            cursor = self._conn.execute("UPDATE buffer_queue SET status = 'RETRY_PENDING', error_message = 'orphaned - worker crash' WHERE status = 'PROCESSING'")
            self._conn.commit()
            return cursor.rowcount

    def cleanup_completed(self, max_age_seconds=3600.0):
        with self._lock:
            cutoff = time.monotonic() - max_age_seconds
            cursor = self._conn.execute('DELETE FROM buffer_queue WHERE status = ? AND processed_at < ?', ('COMPLETED', cutoff))
            self._conn.commit()
            return cursor.rowcount

    def close(self):
        self._conn.close()


class BackpressureController:
    def __init__(self, warning_threshold=1000, critical_threshold=5000, max_threshold=10000):
        self.warning_threshold = warning_threshold
        self.critical_threshold = critical_threshold
        self.max_threshold = max_threshold
        self._level = BackpressureLevel.NORMAL
        self._lock = threading.Lock()
        self._ingestion_rate = 1.0

    def evaluate(self, queue_depth):
        with self._lock:
            if queue_depth >= self.max_threshold:
                self._level = BackpressureLevel.CRITICAL; self._ingestion_rate = 0.0
            elif queue_depth >= self.critical_threshold:
                self._level = BackpressureLevel.CRITICAL; self._ingestion_rate = 0.25
            elif queue_depth >= self.warning_threshold:
                self._level = BackpressureLevel.WARNING; self._ingestion_rate = 0.5
            else:
                self._level = BackpressureLevel.NORMAL; self._ingestion_rate = 1.0
            return self._level

    @property
    def level(self): return self._level

    @property
    def ingestion_rate(self): return self._ingestion_rate

    @property
    def should_pause_producers(self): return self._level == BackpressureLevel.CRITICAL and self._ingestion_rate == 0.0

    def get_status(self):
        return {'level': self._level.value, 'ingestion_rate': self._ingestion_rate,
                'should_pause_producers': self.should_pause_producers,
                'warning_threshold': self.warning_threshold,
                'critical_threshold': self.critical_threshold,
                'max_threshold': self.max_threshold}


class IdempotencyGuard:
    def __init__(self, max_size=100000):
        self.max_size = max_size
        self._seen = set()
        self._lock = threading.Lock()

    def check_and_mark(self, key):
        with self._lock:
            if key in self._seen:
                return False
            if len(self._seen) >= self.max_size:
                to_remove = list(self._seen)[:self.max_size // 10]
                for k in to_remove:
                    self._seen.discard(k)
            self._seen.add(key)
            return True

    def is_seen(self, key):
        with self._lock:
            return key in self._seen

    def reset(self):
        with self._lock:
            self._seen.clear()

    def size(self):
        with self._lock:
            return len(self._seen)


class BatchProcessor:
    def __init__(self, batch_size=50, batch_timeout=5.0, process_func=None):
        self.batch_size = batch_size
        self.batch_timeout = batch_timeout
        self.process_func = process_func
        self._buffer = []
        self._lock = threading.Lock()
        self._last_flush = time.monotonic()
        self._total_processed = 0
        self._total_batches = 0

    def add(self, item):
        with self._lock:
            self._buffer.append(item)
            now = time.monotonic()
            if len(self._buffer) >= self.batch_size or (now - self._last_flush) >= self.batch_timeout:
                batch = list(self._buffer)
                self._buffer.clear()
                self._last_flush = now
                self._total_batches += 1
                self._total_processed += len(batch)
                return batch
            return None

    def flush(self):
        with self._lock:
            batch = list(self._buffer)
            self._buffer.clear()
            self._last_flush = time.monotonic()
            if batch:
                self._total_batches += 1
                self._total_processed += len(batch)
            return batch

    def pending_count(self):
        with self._lock:
            return len(self._buffer)

    def get_stats(self):
        return {'batch_size': self.batch_size, 'batch_timeout': self.batch_timeout,
                'pending': self.pending_count(), 'total_processed': self._total_processed,
                'total_batches': self._total_batches}


class BufferMonitor:
    def __init__(self):
        self._metrics = {'items_enqueued': 0, 'items_processed': 0, 'items_failed': 0,
                         'items_retried': 0, 'total_processing_time': 0.0,
                         'processing_times': [], 'queue_depths': {},
                         'throughput_per_second': 0.0, 'last_update': time.monotonic()}
        self._lock = threading.Lock()

    def record_enqueue(self, count=1):
        with self._lock:
            self._metrics['items_enqueued'] += count

    def record_processed(self, item_id, processing_time=0.0):
        with self._lock:
            self._metrics['items_processed'] += 1
            self._metrics['total_processing_time'] += processing_time
            self._metrics['processing_times'].append(processing_time)
            if len(self._metrics['processing_times']) > 1000:
                self._metrics['processing_times'] = self._metrics['processing_times'][-1000:]
            now = time.monotonic()
            elapsed = now - self._metrics['last_update']
            if elapsed > 0:
                self._metrics['throughput_per_second'] = self._metrics['items_processed'] / elapsed

    def record_failed(self, item_id):
        with self._lock:
            self._metrics['items_failed'] += 1

    def record_retry(self, item_id):
        with self._lock:
            self._metrics['items_retried'] += 1

    def update_queue_depth(self, queue_name, depth):
        with self._lock:
            self._metrics['queue_depths'][queue_name] = depth

    def get_metrics(self):
        with self._lock:
            avg_time = 0.0
            if self._metrics['processing_times']:
                times = self._metrics['processing_times']
                avg_time = sum(times) / len(times)
            return {'items_enqueued': self._metrics['items_enqueued'],
                    'items_processed': self._metrics['items_processed'],
                    'items_failed': self._metrics['items_failed'],
                    'items_retried': self._metrics['items_retried'],
                    'avg_processing_time': round(avg_time, 4),
                    'total_processing_time': round(self._metrics['total_processing_time'], 4),
                    'queue_depths': dict(self._metrics['queue_depths']),
                    'throughput_per_second': round(self._metrics['throughput_per_second'], 2)}

    def get_status(self):
        return {'metrics': self.get_metrics(), 'timestamp': datetime.now(UTC).isoformat()}


class BufferOrchestrator:
    def __init__(self, db_path=':memory:', max_queue_size=10000,
                 warning_threshold=1000, critical_threshold=5000,
                 max_threshold=10000, batch_size=50, batch_timeout=5.0):
        self.queue = PersistentBufferQueue(db_path=db_path, max_size=max_queue_size)
        self.backpressure = BackpressureController(warning_threshold=warning_threshold,
                                                  critical_threshold=critical_threshold,
                                                  max_threshold=max_threshold)
        self.idempotency = IdempotencyGuard()
        self.batch_processor = BatchProcessor(batch_size=batch_size, batch_timeout=batch_timeout)
        self.monitor = BufferMonitor()
        self.logical_queues = {QUEUE_ENGINE_RESULTS: [], QUEUE_ASSET_INTELLIGENCE: [],
                               QUEUE_ENDPOINTS: [], QUEUE_FINDINGS: [], QUEUE_STORAGE: []}
        self._event_bus = None
        self._stop_event = threading.Event()

    def set_event_bus(self, event_bus):
        self._event_bus = event_bus

    def enqueue(self, item):
        stats = self.queue.get_stats()
        total_pending = stats['pending'] + stats['processing']
        self.backpressure.evaluate(total_pending)
        if self.backpressure.should_pause_producers:
            raise RuntimeError('Backpressure: producers paused due to queue overload')
        item_id = self.queue.enqueue(item)
        self.monitor.record_enqueue()
        self.monitor.update_queue_depth(item.queue_name, stats['pending'] + 1)
        if self._event_bus:
            try:
                self._event_bus.publish(event_type=item.event_type,
                    payload={'queue_item_id': item_id, 'queue_name': item.queue_name},
                    source_component='buffer_layer',
                    metadata={'priority': item.priority, 'execution_id': item.execution_id})
            except Exception as e:
                logger.warning('Failed to publish buffer event: %s', e)
        return item_id

    def dequeue(self, queue_name=None, limit=10, worker_id=''):
        return self.queue.dequeue(queue_name=queue_name, limit=limit, worker_id=worker_id)

    def acknowledge(self, item_id, processing_time=0.0):
        self.queue.acknowledge(item_id)
        self.monitor.record_processed(item_id, processing_time)

    def fail(self, item_id, error, retry=True):
        self.queue.fail(item_id, error, retry)
        if retry:
            self.monitor.record_retry(item_id)
        else:
            self.monitor.record_failed(item_id)

    def get_queue_stats(self, queue_name=None):
        stats = self.queue.get_stats(queue_name)
        self.monitor.update_queue_depth(queue_name or 'all', stats['pending'])
        return stats

    def get_backpressure_status(self):
        return self.backpressure.get_status()

    def get_monitor_status(self):
        return self.monitor.get_status()

    def get_idempotency_stats(self):
        return {'seen_count': self.idempotency.size()}

    def get_batch_stats(self):
        return self.batch_processor.get_stats()

    def get_full_status(self):
        return {
            'queues': {name: self.queue.get_stats(name) for name in self.logical_queues},
            'backpressure': self.backpressure.get_status(),
            'monitor': self.monitor.get_status(),
            'idempotency': self.get_idempotency_stats(),
            'batch': self.get_batch_stats(),
            'timestamp': datetime.now(UTC).isoformat(),
        }

    def recover_orphaned(self):
        return self.queue.recover_orphaned()

    def cleanup_completed(self, max_age_seconds=3600.0):
        return self.queue.cleanup_completed(max_age_seconds)

    def close(self):
        self._stop_event.set()
        self.queue.close()


def create_buffering_layer(db_path=':memory:', **kwargs):
    return BufferOrchestrator(db_path=db_path, **kwargs)


class EngineResultBuffer:
    def __init__(self, orchestrator):
        self.orchestrator = orchestrator

    def buffer_engine_result(self, engine_name, result_type, payload, execution_id=None, priority=QueuePriority.MEDIUM.value):
        item = QueueItem(event_type='engine.' + result_type, source_component='engine:' + engine_name,
                        execution_id=execution_id, payload=payload, priority=priority,
                        queue_name=QUEUE_ENGINE_RESULTS,
                        idempotency_key='%s:%s:%s' % (engine_name, execution_id, hash(str(payload))) if execution_id else None)
        return self.orchestrator.enqueue(item)

    def buffer_engine_results_batch(self, engine_name, result_type, payloads, execution_id=None, priority=QueuePriority.MEDIUM.value):
        ids = []
        for payload in payloads:
            ids.append(self.buffer_engine_result(engine_name, result_type, payload, execution_id, priority))
        return ids

    def buffer_finding(self, finding_data, execution_id=None, priority=QueuePriority.HIGH.value):
        item = QueueItem(event_type='finding.detected', source_component='security_validation',
                        execution_id=execution_id, payload=finding_data, priority=priority,
                        queue_name=QUEUE_FINDINGS, idempotency_key=finding_data.get('idempotency_key'))
        return self.orchestrator.enqueue(item)

    def buffer_endpoint(self, endpoint_data, execution_id=None, priority=QueuePriority.MEDIUM.value):
        item = QueueItem(event_type='endpoint.discovered', source_component='engine_adapter',
                        execution_id=execution_id, payload=endpoint_data, priority=priority,
                        queue_name=QUEUE_ENDPOINTS, idempotency_key=endpoint_data.get('url'))
        return self.orchestrator.enqueue(item)

    def buffer_asset(self, asset_data, execution_id=None, priority=QueuePriority.MEDIUM.value):
        item = QueueItem(event_type='asset.discovered', source_component='engine_adapter',
                        execution_id=execution_id, payload=asset_data, priority=priority,
                        queue_name=QUEUE_ASSET_INTELLIGENCE)
        return self.orchestrator.enqueue(item)


__all__ = ['QueueStatus', 'QueuePriority', 'BackpressureLevel', 'QueueItem',
           'QUEUE_ENGINE_RESULTS', 'QUEUE_ASSET_INTELLIGENCE', 'QUEUE_ENDPOINTS',
           'QUEUE_FINDINGS', 'QUEUE_STORAGE', 'QUEUE_DEFAULT', 'PersistentBufferQueue',
           'BackpressureController', 'IdempotencyGuard', 'BatchProcessor',
           'BufferMonitor', 'BufferOrchestrator', 'EngineResultBuffer',
           'create_buffering_layer']
