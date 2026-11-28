"""Prometheus text-format metrics for a scan run."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Metrics:
    def __init__(self) -> None:
        self.counters: dict[str, float] = {
            "subdomains_discovered": 0,
            "candidates_checked": 0,
            "confirmed_total": 0,
            "manual_review_total": 0,
            "resolve_failures": 0,
            "http_429_total": 0,
        }
        self.gauges: dict[str, float] = {"scan_duration_seconds": 0.0}

    def inc(self, name: str, value: float = 1.0) -> None:
        self.counters[name] = self.counters.get(name, 0.0) + value

    def set_gauge(self, name: str, value: float) -> None:
        self.gauges[name] = value

    def render(self) -> str:
        lines = []
        for name, val in self.counters.items():
            lines.append(f"# TYPE scan_{name} counter")
            lines.append(f"scan_{name} {val}")
        for name, val in self.gauges.items():
            lines.append(f"# TYPE scan_{name} gauge")
            lines.append(f"scan_{name} {val}")
        return "\n".join(lines) + "\n"

    def save(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(self.render(), encoding="utf-8")


def serve_metrics(metrics: "Metrics", port: int, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    """Start a background Prometheus exporter exposing ``metrics`` on ``/metrics``.

    Returns the running server; call ``shutdown()`` on it to stop. The handler
    renders the live counters/gauges on every scrape so the endpoint reflects
    scan progress in real time.
    """

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
            if self.path.rstrip("/") not in ("/metrics", ""):
                self.send_response(404)
                self.end_headers()
                return
            body = metrics.render().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args, **kwargs) -> None:  # silence default logging
            return

    server = ThreadingHTTPServer((host, port), _Handler)
    thread = threading.Thread(target=server.serve_forever, name="metrics-exporter", daemon=True)
    thread.start()
    return server