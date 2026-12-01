"""Animated terminal activity system for long-running operations.

The display renders a smooth, module-specific ASCII mascot animation with live
statistics while a task runs. Every statistic is supplied by the caller from
the running process (module results, worker counters, engine return values);
this module never fabricates progress. Elapsed time is the only value derived
here, and it comes from the real monotonic clock.

The animation degrades gracefully:

* On a real TTY it renders an in-place ANSI animation (no scrolling).
* On CI / non-TTY terminals it falls back to plain start/finish lines with the
  same real statistics and emits no escape codes.
* ``ENUMERATOR_ACTIVITY=0`` forces plain mode; ``=1`` forces animation when a
  TTY is present.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Self

# ---------------------------------------------------------------------------
# Mascots: one animation family per module kind. Each family is a list of
# frames; every frame in a family has the same number of lines so the live
# region height stays constant while that family animates.
# ---------------------------------------------------------------------------

_MASCOTS: dict[str, list[str]] = {
    "recon": [
        "    .-\"\"\"\"\"-.\n   /  .  .  \\      R\n  |   (  )   |  <=== S\n   \\  '  '  /\n    '-....-'",
        "    .-\"\"\"\"\"-.\n   /  .  .  \\     R\n  |   (  )   |  <== S\n   \\  '  '  /\n    '-....-'",
        "    .-\"\"\"\"\"-.\n   /  .  .  \\    R\n  |   (  )   |  <== S\n   \\  '  '  /\n    '-....-'",
        "    .-\"\"\"\"\"-.\n   /  .  .  \\   R\n  |   (  )   |  <== S\n   \\  '  '  /\n    '-....-'",
    ],
    "crawler": [
        "   . / \\ .\n  (  o o  )\n   /|   |\\\n   . ' ' .",
        "   . / \\ .\n  (  o o  )\n   \\|   |/\n   . ' ' .",
        "   . \\ / .\n  (  o o  )\n   /|   |\\\n   . ' ' .",
        "   . \\ / .\n  (  o o  )\n   \\|   |/\n   . ' ' .",
    ],
    "dns": [
        "     .--.\n   .'    '.   D\n  /  .--.  \\\n  |  (  )  |\n   \\  '--' /\n    '.  .'",
        "     .--.\n   .'    '.  D\n  /  .--.  \\\n  |  (  )  |\n   \\  '--' /\n    '.  .'",
        "     .--.\n   .'    '. D\n  /  .--.  \\\n  |  (  )  |\n   \\  '--' /\n    '.  .'",
        "     .--.\n   .'    '.D\n  /  .--.  \\\n  |  (  )  |\n   \\  '--' /\n    '.  .'",
    ],
    "security": [
        "   .-\"\"\"\"-.\n  /  ___  \\\n |  /   \\  |   S\n | |  X  | |\n  \\ \\___/ /\n   '-...-'",
        "   .-\"\"\"\"-.\n  /  ___  \\\n |  /   \\  |  S\n | |  X  | |\n  \\ \\___/ /\n   '-...-'",
        "   .-\"\"\"\"-.\n  /  ___  \\\n |  /   \\  | S\n | |  X  | |\n  \\ \\___/ /\n   '-...-'",
        "   .-\"\"\"\"-.\n  /  ___  \\\n |  /   \\  |S\n | |  X  | |\n  \\ \\___/ /\n   '-...-'",
    ],
    "report": [
        "  +--------+\n  |  ____  |\n  | |    | |   R\n  | |____| |\n  |        |\n  +--------+",
        "  +--------+\n  |  ____  |\n  | |    | |  R\n  | |____| |\n  |        |\n  +--------+",
        "  +--------+\n  |  ____  |\n  | |    | | R\n  | |____| |\n  |        |\n  +--------+",
        "  +--------+\n  |  ____  |\n  | |    | |R\n  | |____| |\n  |        |\n  +--------+",
    ],
    "worker": [
        "   .----.\n  / .--. \\     W\n | |    | |\n  \\ \\__/ /\n   '----'",
        "   .----.\n  / .--. \\    W\n | |    | |\n  \\ \\__/ /\n   '----'",
        "   .----.\n  / .--. \\   W\n | |    | |\n  \\ \\__/ /\n   '----'",
        "   .----.\n  / .--. \\  W\n | |    | |\n  \\ \\__/ /\n   '----'",
    ],
    "generic": [
        "   .----.\n  / .--. \\     S\n | |    | |\n  \\ \\__/ /\n   '----'",
        "   .----.\n  / .--. \\    S\n | |    | |\n  \\ \\__/ /\n   '----'",
        "   .----.\n  / .--. \\   S\n | |    | |\n  \\ \\__/ /\n   '----'",
        "   .----.\n  / .--. \\  S\n | |    | |\n  \\ \\__/ /\n   '----'",
    ],
}

# Map workflow module names to mascot families.
_FAMILY_BY_MODULE: dict[str, str] = {
    "recon": "recon",
    "crawl": "crawler",
    "crawler": "crawler",
    "dns": "dns",
    "network": "dns",
    "email": "dns",
    "web": "crawler",
    "intelligence": "generic",
    "takeover": "security",
    "security": "security",
    "parameters": "generic",
    "report": "report",
    "reporting": "report",
    "dashboard": "report",
    "worker": "worker",
}


def family_for(module: str) -> str:
    """Return the mascot family for a module name (falls back to generic)."""
    if not module:
        return "generic"
    key = module.split(":")[0].strip().lower()
    return _FAMILY_BY_MODULE.get(key, "generic")


@dataclass
class ActivityStats:
    """Real statistics shown while a task runs.

    Values are only ever changed by the caller from the running process.
    """

    module: str = ""
    total: int | None = None
    items: int = 0
    discoveries: int = 0
    findings: int = 0
    errors: int = 0
    detail: str = ""


def _supports_animation() -> bool:
    """True when the terminal can render an in-place ANSI animation."""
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


def _fmt_elapsed(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m{secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"


class Activity:
    """Context manager that animates a module mascot with live statistics.

    Usage::

        with Activity("recon", total=len(mods)) as act:
            for row in rows:
                act.bump(items=1, findings=row["findings"])
                act.set_module(row["module"])
    """

    def __init__(self, module: str, *, total: int | None = None,
                 enabled: bool | None = None, fps: float = 8.0):
        self.stats = ActivityStats(module=module, total=total)
        self.fps = max(2.0, fps)
        self._enabled = _supports_animation() if enabled is None else enabled
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._start_ts = 0.0
        self._prev_lines = 0
        self._frame = 0

    # -- lifecycle ---------------------------------------------------------

    @property
    def animated(self) -> bool:
        """True when the in-place animation is active (False in plain mode)."""
        return self._enabled

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None:
                return
            self._start_ts = time.monotonic()
            if self._enabled:
                self._thread = threading.Thread(
                    target=self._run, name="activity", daemon=True)
                self._thread.start()
            else:
                self._plain_start()

    def stop(self) -> None:
        with self._lock:
            thread = self._thread
            self._thread = None
        if thread is not None:
            self._stop.set()
            thread.join(timeout=2.0)
            self._clear_region()
        else:
            self._plain_stop()

    # -- live updates (thread-safe) ---------------------------------------

    def update(self, **kwargs: Any) -> None:
        with self._lock:
            for key, value in kwargs.items():
                if hasattr(self.stats, key):
                    setattr(self.stats, key, value)

    def set_module(self, module: str) -> None:
        self.update(module=module)

    def note(self, text: str) -> None:
        self.update(detail=text)

    def bump(self, *, items: int = 0, discoveries: int = 0,
             findings: int = 0, errors: int = 0) -> None:
        with self._lock:
            self.stats.items += items
            self.stats.discoveries += discoveries
            self.stats.findings += findings
            self.stats.errors += errors

    def apply_result(self, result: dict) -> None:
        """Fold real counts from an engine result dict into the stats."""
        if not isinstance(result, dict):
            return
        items = _first_int(result, "pages", "collected", "checked", "scored",
                           "assets", "targets", "jobs", "runs", "domains",
                           "scanned", "processed")
        discoveries = _first_int(result, "urls", "endpoints", "parameters",
                                 "js_files", "technologies", "robots",
                                 "sitemap", "ports", "assets", "domains",
                                 "relations", "records")
        findings = _first_int(result, "findings", "findings_created",
                              "confirmed", "mail_security_findings")
        errors = _first_int(result, "errors", "failed", "retries")
        self.bump(items=items, discoveries=discoveries, findings=findings,
                  errors=errors)

    # -- rendering ---------------------------------------------------------

    def _run(self) -> None:
        while not self._stop.is_set():
            self._render()
            self._stop.wait(1.0 / self.fps)

    def _render(self) -> None:
        with self._lock:
            stats = self.stats
            family = family_for(stats.module)
            frames = _MASCOTS.get(family, _MASCOTS["generic"])
            frame = frames[self._frame % len(frames)]
            self._frame += 1
            elapsed = _fmt_elapsed(time.monotonic() - self._start_ts)
            block = self._compose(frame, stats, elapsed)
            self._paint(block)

    def _compose(self, frame: str, stats: ActivityStats, elapsed: str) -> str:
        items = f"{stats.items}/{stats.total}" if stats.total else str(stats.items)
        lines = frame.split("\n")
        lines.append("")
        lines.append(f"  {stats.module or 'task'}  elapsed {elapsed}")
        lines.append(
            f"  items {items}  discoveries {stats.discoveries}  "
            f"findings {stats.findings}  errors {stats.errors}")
        if stats.detail:
            lines.append(f"  {stats.detail}")
        return "\n".join(lines)

    def _paint(self, block: str) -> None:
        out = sys.stdout
        try:
            if self._prev_lines > 0:
                out.write(f"\033[{self._prev_lines - 1}A\r")
            out.write("\033[J")
            out.write(_ansi(block))
            out.flush()
            self._prev_lines = block.count("\n") + 1
        except Exception:  # noqa: BLE001
            self._enabled = False

    def _clear_region(self) -> None:
        out = sys.stdout
        try:
            if self._prev_lines > 0:
                out.write(f"\033[{self._prev_lines - 1}A\r")
            out.write("\033[J")
            out.flush()
        except Exception:  # noqa: BLE001
            self._enabled = False
        self._prev_lines = 0

    # -- plain (CI / non-TTY) fallback ------------------------------------

    def _plain_start(self) -> None:
        sys.stdout.write(f"[activity] {self.stats.module or 'task'}: started\n")
        sys.stdout.flush()

    def _plain_stop(self) -> None:
        s = self.stats
        elapsed = _fmt_elapsed(time.monotonic() - self._start_ts)
        items = f"{s.items}/{s.total}" if s.total else str(s.items)
        sys.stdout.write(
            f"[activity] {s.module or 'task'}: done in {elapsed} | "
            f"items={items} discoveries={s.discoveries} "
            f"findings={s.findings} errors={s.errors}\n")
        sys.stdout.flush()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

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


def _ansi(text: str) -> str:
    """Apply minimal ANSI colouring to a plain block."""
    out = []
    for line in text.split("\n"):
        if "elapsed" in line:
            out.append(f"\033[36m{line}\033[0m")
        elif line.startswith("  items"):
            out.append(f"\033[2m{line}\033[0m")
        else:
            out.append(line)
    return "\n".join(out)


def activity(module: str, *, total: int | None = None,
             enabled: bool | None = None) -> Activity:
    """Convenience factory mirroring :class:`Activity`."""
    return Activity(module, total=total, enabled=enabled)