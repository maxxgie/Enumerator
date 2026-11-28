"""Observability export — structured JSON logging, Prometheus metrics, and
optional OpenTelemetry tracing.

Everything works offline with the standard library. OpenTelemetry and the
Prometheus client are used when importable; otherwise a self-contained
Prometheus text renderer and a no-op tracer keep the API stable.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

try:  # optional, real integration when present
    from opentelemetry import trace as _otel_trace  # type: ignore
    from opentelemetry.sdk.trace import TracerProvider  # type: ignore
    from opentelemetry.sdk.trace.export import (  # type: ignore
        BatchSpanProcessor, ConsoleSpanExporter)
    _OTEL_AVAILABLE = True
except Exception:  # noqa: BLE001
    _otel_trace = None  # type: ignore
    _OTEL_AVAILABLE = False


class JsonFormatter(logging.Formatter):
    """Render log records as single-line JSON with a stable schema."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        for key in ("request_id", "worker", "host", "event"):
            val = getattr(record, key, None)
            if val is not None:
                payload[key] = val
        return json.dumps(payload, ensure_ascii=False)


def setup_logging(level: str = "INFO", path: str | Path | None = None,
                  max_bytes: int = 10 * 1024 * 1024,
                  backup_count: int = 5) -> logging.Logger:
    """Configure the root logger with JSON output to stderr and optional file."""
    logger = logging.getLogger()
    logger.setLevel(level.upper())
    for h in list(logger.handlers):
        logger.removeHandler(h)
    stream = logging.StreamHandler()
    stream.setFormatter(JsonFormatter())
    logger.addHandler(stream)
    if path is not None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        fh = RotatingFileHandler(p, maxBytes=max_bytes, backupCount=backup_count,
                                 encoding="utf-8")
        fh.setFormatter(JsonFormatter())
        logger.addHandler(fh)
    return logger


class _Counter:
    __slots__ = ("name", "help", "labels", "value", "lock")

    def __init__(self, name: str, help_text: str, labels: tuple[str, ...]):
        self.name = name
        self.help = help_text
        self.labels = labels
        self.value: dict[tuple, float] = {}
        self.lock = threading.Lock()

    def inc(self, value: float = 1.0, **labels: Any) -> None:
        key = tuple(str(labels.get(l, "")) for l in self.labels)
        with self.lock:
            self.value[key] = self.value.get(key, 0.0) + value


class _Gauge:
    __slots__ = ("name", "help", "labels", "value", "lock")

    def __init__(self, name: str, help_text: str, labels: tuple[str, ...]):
        self.name = name
        self.help = help_text
        self.labels = labels
        self.value: dict[tuple, float] = {}
        self.lock = threading.Lock()

    def set(self, value: float, **labels: Any) -> None:
        key = tuple(str(labels.get(l, "")) for l in self.labels)
        with self.lock:
            self.value[key] = float(value)


class _Histogram:
    __slots__ = ("name", "help", "labels", "buckets", "sums", "counts", "lock")

    def __init__(self, name: str, help_text: str, labels: tuple[str, ...],
                 buckets: tuple[float, ...]):
        self.name = name
        self.help = help_text
        self.labels = labels
        self.buckets = buckets
        self.sums: dict[tuple, float] = {}
        self.counts: dict[tuple, int] = {}
        self.lock = threading.Lock()

    def observe(self, value: float, **labels: Any) -> None:
        key = tuple(str(labels.get(l, "")) for l in self.labels)
        with self.lock:
            self.sums[key] = self.sums.get(key, 0.0) + value
            self.counts[key] = self.counts.get(key, 0) + 1


class PrometheusRegistry:
    """Self-contained Prometheus text exposition (no client dependency)."""

    def __init__(self) -> None:
        self._metrics: dict[str, _Counter | _Gauge | _Histogram] = {}
        self._lock = threading.Lock()

    def counter(self, name: str, help_text: str = "",
                labels: tuple[str, ...] = ()) -> _Counter:
        with self._lock:
            m = self._metrics.get(name)
            if m is None:
                m = _Counter(name, help_text, labels)
                self._metrics[name] = m
            return m  # type: ignore[return-value]

    def gauge(self, name: str, help_text: str = "",
              labels: tuple[str, ...] = ()) -> _Gauge:
        with self._lock:
            m = self._metrics.get(name)
            if m is None:
                m = _Gauge(name, help_text, labels)
                self._metrics[name] = m
            return m  # type: ignore[return-value]

    def histogram(self, name: str, help_text: str = "",
                  labels: tuple[str, ...] = (),
                  buckets: tuple[float, ...] = (0.005, 0.01, 0.05, 0.1, 0.5, 1, 5)) -> _Histogram:
        with self._lock:
            m = self._metrics.get(name)
            if m is None:
                m = _Histogram(name, help_text, labels, buckets)
                self._metrics[name] = m
            return m  # type: ignore[return-value]

    def render(self) -> str:
        lines: list[str] = []
        with self._lock:
            metrics = list(self._metrics.values())
        for m in metrics:
            lines.append(f"# HELP {m.name} {m.help}")
            type_name = ("counter" if isinstance(m, _Counter)
                         else "gauge" if isinstance(m, _Gauge) else "histogram")
            lines.append(f"# TYPE {m.name} {type_name}")
            if isinstance(m, _Histogram):
                for key, total in m.sums.items():
                    labels = self._fmt_labels(m.labels, key)
                    for b in m.buckets:
                        le = key + (str(b),)
                        lines.append(f"{m.name}_bucket{self._fmt_labels(m.labels + ('le',), le)} {int(total <= b)}")
                    lines.append(f"{m.name}_sum{labels} {total}")
                    lines.append(f"{m.name}_count{labels} {m.counts.get(key, 0)}")
            else:
                for key, val in m.value.items():
                    lines.append(f"{m.name}{self._fmt_labels(m.labels, key)} {val}")
        return "\n".join(lines) + "\n"

    @staticmethod
    def _fmt_labels(names: tuple[str, ...], key: tuple) -> str:
        if not names:
            return ""
        parts = [f'{n}="{v}"' for n, v in zip(names, key)]
        return "{" + ",".join(parts) + "}"


class OTelTracer:
    """Thin wrapper over OpenTelemetry; degrades to a no-op when absent."""

    def __init__(self, service_name: str = "takeover-scanner"):
        self.available = _OTEL_AVAILABLE
        self.service_name = service_name
        self._tracer = None
        if _OTEL_AVAILABLE:
            provider = TracerProvider()
            endpoint = __import__("os").environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
            if endpoint:
                from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (  # type: ignore
                    OTLPSpanExporter)
                provider.add_span_processor(
                    BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint)))
            _otel_trace.set_tracer_provider(provider)  # type: ignore[union-attr]
            self._tracer = _otel_trace.get_tracer(service_name)  # type: ignore[union-attr]

    @contextmanager
    def span(self, name: str, **attrs: Any):
        if self._tracer is None:
            yield _NullSpan()
            return
        with self._tracer.start_as_current_span(name) as span:  # type: ignore[union-attr]
            for k, v in attrs.items():
                try:
                    span.set_attribute(k, v)
                except Exception:  # noqa: BLE001
                    pass
            yield span


class _NullSpan:
    def set_attribute(self, *_a, **_k) -> None:
        return None


class Telemetry:
    """Facade combining metrics, tracing and structured logging."""

    def __init__(self, service_name: str = "takeover-scanner",
                 log_path: str | Path | None = None):
        self.registry = PrometheusRegistry()
        self.tracer = OTelTracer(service_name)
        self.logger = setup_logging(path=log_path)
        self._start = time.monotonic()

    def counter(self, name: str, help_text: str = "",
                labels: tuple[str, ...] = ()) -> _Counter:
        return self.registry.counter(name, help_text, labels)

    def gauge(self, name: str, help_text: str = "",
              labels: tuple[str, ...] = ()) -> _Gauge:
        return self.registry.gauge(name, help_text, labels)

    def histogram(self, name: str, help_text: str = "",
                  labels: tuple[str, ...] = ()) -> _Histogram:
        return self.registry.histogram(name, help_text, labels)

    def span(self, name: str, **attrs: Any):
        return self.tracer.span(name, **attrs)

    def metrics_text(self) -> str:
        return self.registry.render()

    def uptime_seconds(self) -> float:
        return round(time.monotonic() - self._start, 3)

    def info(self, message: str, **fields: Any) -> None:
        self.logger.info(message, extra=fields)

    def error(self, message: str, **fields: Any) -> None:
        self.logger.error(message, extra=fields)