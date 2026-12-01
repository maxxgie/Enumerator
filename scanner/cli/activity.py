"""Animated active-work indicator for long-running operations.

While a module/task runs, the display animates the ``>`` prefix in place
(``>recon`` -> ``>>recon`` -> ``>>>recon``) to show activity, then prints a
``<<<recon done`` marker when it finishes. The animation rewrites a single line
in place (no scrolling) and is used for every module, not just recon.

On non-TTY / CI terminals it degrades to a single static ``>>>module`` line.

Statistics are still tracked from the real running process (module results,
worker counters, engine return values) and can be queried by callers, but are
not rendered. Nothing is fabricated.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Self

_STATES = ("idle", "running", "searching", "crawling", "scanning",
           "thinking", "success", "warning", "failure", "celebration")


@dataclass
class ActivityStats:
    """Real statistics tracked while a task runs (not rendered)."""

    module: str = ""
    task: str = ""
    total: int | None = None
    items: int = 0
    assets: int = 0
    urls: int = 0
    endpoints: int = 0
    findings: int = 0
    discoveries: int = 0
    errors: int = 0
    detail: str = ""


def _supports_animation() -> bool:
    """True when the terminal can animate a line in place."""
    forced = os.environ.get("ENUMERATOR_ACTIVITY")
    if forced == "0":
        return False
    if os.environ.get("CI"):
        return False
    if os.environ.get("TERM") in ("dumb", "unknown"):
        return False
    if forced == "1":
        return True
    try:
        return bool(sys.stdout.isatty())
    except Exception:  # noqa: BLE001
        return False


class Activity:
    """Context manager that animates ``>module`` while work runs.

    Usage::

        with Activity("recon", total=len(mods)) as act:
            for row in rows:
                act.set_module(row["module"])
                act.bump(items=1, findings=row["findings"])
    """

    def __init__(self, module: str, *, total: int | None = None,
                 enabled: bool | None = None, fps: float = 6.0):
        self.stats = ActivityStats(module=module, total=total)
        self._enabled = _supports_animation() if enabled is None else enabled
        self.fps = max(3.0, fps)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._start_ts = 0.0
        self._state = "running"
        self._frame = 0
        self._prev_width = 0

    # -- lifecycle ---------------------------------------------------------

    @property
    def animated(self) -> bool:
        """True when the in-place ``>`` animation is active."""
        return self._enabled

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None or self._start_ts:
                return
            self._start_ts = time.monotonic()
            module = self.stats.module or "task"
            if self._enabled:
                self._thread = threading.Thread(
                    target=self._run, name="activity", daemon=True)
                self._thread.start()
            else:
                self._emit(f">>>{module}")

    def stop(self) -> None:
        with self._lock:
            thread = self._thread
            self._thread = None
            module = self.stats.module or "task"
            state = self._state
            detail = self.stats.detail
        if thread is not None:
            self._stop.set()
            thread.join(timeout=2.0)
            self._clear_line()
        tag = {"celebration": "ok", "failure": "failed"}.get(state, "done")
        line = f"<<<{module} {tag}"
        if state == "failure" and detail:
            line += f": {detail}"
        self._emit(line)
        with self._lock:
            self._start_ts = 0.0

    def complete(self) -> None:
        """Mark the task successful."""
        with self._lock:
            self._state = "celebration"

    def fail(self, error: str = "") -> None:
        """Mark the task failed."""
        with self._lock:
            self._state = "failure"
            if error:
                self.stats.detail = error

    def set_state(self, state: str) -> None:
        """Set an explicit state (idle/running/searching/...)."""
        if state not in _STATES:
            raise ValueError(f"unknown state: {state}")
        with self._lock:
            self._state = state

    # -- live updates (thread-safe) ---------------------------------------

    def update(self, **kwargs: Any) -> None:
        with self._lock:
            for key, value in kwargs.items():
                if hasattr(self.stats, key):
                    setattr(self.stats, key, value)

    def set_module(self, module: str) -> None:
        with self._lock:
            changed = module != self.stats.module
            self.stats.module = module
            started = self._start_ts > 0
        # Static mode prints a fresh marker per module; animated mode updates
        # the single live line automatically.
        if changed and started and not self._enabled:
            self._emit(f">>>{module or 'task'}")

    def set_task(self, task: str) -> None:
        self.update(task=task)

    def note(self, text: str) -> None:
        self.update(detail=text)

    def bump(self, *, items: int = 0, discoveries: int = 0,
             findings: int = 0, errors: int = 0, assets: int = 0,
             urls: int = 0, endpoints: int = 0) -> None:
        with self._lock:
            self.stats.items += items
            self.stats.discoveries += discoveries
            self.stats.findings += findings
            self.stats.errors += errors
            self.stats.assets += assets
            self.stats.urls += urls
            self.stats.endpoints += endpoints

    def apply_result(self, result: dict) -> None:
        """Fold real counts from an engine result dict into the stats."""
        if not isinstance(result, dict):
            return
        items = _first_int(result, "pages", "collected", "checked", "scored",
                           "targets", "jobs", "runs", "domains", "scanned",
                           "processed")
        assets = _first_int(result, "assets", "targets", "hosts", "domains")
        urls = _first_int(result, "urls", "requests", "visited", "pages")
        endpoints = _first_int(result, "endpoints", "api_endpoints", "routes")
        discoveries = _first_int(result, "js_files", "technologies", "robots",
                                 "sitemap", "ports", "relations", "records")
        findings = _first_int(result, "findings", "findings_created",
                              "confirmed", "mail_security_findings")
        errors = _first_int(result, "errors", "failed", "retries")
        self.bump(items=items, assets=assets, urls=urls, endpoints=endpoints,
                  discoveries=discoveries, findings=findings, errors=errors)

    # -- animation ---------------------------------------------------------

    def _run(self) -> None:
        while not self._stop.is_set():
            with self._lock:
                module = self.stats.module or "task"
            bars = ">" * (self._frame % 3 + 1)
            self._paint_line(f"{bars}{module}")
            self._frame += 1
            self._stop.wait(1.0 / self.fps)

    def _paint_line(self, text: str) -> None:
        out = sys.stdout
        try:
            pad = max(self._prev_width - len(text), 0)
            out.write("\r" + text + " " * pad)
            out.flush()
            self._prev_width = len(text)
        except Exception:  # noqa: BLE001
            self._enabled = False

    def _clear_line(self) -> None:
        out = sys.stdout
        try:
            out.write("\r" + " " * self._prev_width + "\r")
            out.flush()
        except Exception:  # noqa: BLE001, S110
            pass
        self._prev_width = 0

    # -- output ------------------------------------------------------------

    def _emit(self, line: str) -> None:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def _first_int(result: dict, *keys: str) -> int:
    for key in keys:
        value = result.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            return int(value)
    return 0


def activity(module: str, *, total: int | None = None,
             enabled: bool | None = None) -> Activity:
    """Convenience factory mirroring :class:`Activity`."""
    return Activity(module, total=total, enabled=enabled)