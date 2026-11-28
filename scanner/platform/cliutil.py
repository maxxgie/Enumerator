"""CLI professionalization helpers (Phase 7).

JSON output mode, machine-readable errors, CLI history, diagnostics and
color themes. Integrates with click/rich when available.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


class CLIError(Exception):
    """Machine-readable CLI error."""

    def __init__(self, code: str, message: str, details: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict:
        return {"ok": False, "error": {"code": self.code,
                                       "message": self.message,
                                       "details": self.details}}


class JSONOutput:
    """Emit machine-readable JSON results."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled

    def emit(self, data) -> None:
        if self.enabled:
            print(json.dumps({"ok": True, "data": data}, default=str))


class CLIHistory:
    def __init__(self, path: str | Path = "reports/cli_history.jsonl"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, command: str, args: dict | None = None) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(),
                                 "command": command, "args": args or {}}) + "\n")

    def tail(self, limit: int = 50) -> list[dict]:
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except Exception:  # noqa: BLE001
            return []
        out = []
        for ln in lines[-limit:]:
            try:
                out.append(json.loads(ln))
            except Exception:  # noqa: BLE001
                continue
        return out


THEMES = {
    "default": {"primary": "#2f81f7", "success": "#3fb950", "danger": "#f85149"},
    "dark": {"primary": "#58a6ff", "success": "#57ab5a", "danger": "#ff7b72"},
    "light": {"primary": "#0969da", "success": "#1a7f37", "danger": "#cf222e"},
}


def theme(name: str = "default") -> dict:
    return THEMES.get(name, THEMES["default"])


def diagnostics(db=None, config_path: str | Path | None = None) -> dict:
    """Collect CLI diagnostics (DB, config, platform)."""
    import platform
    out = {"python": platform.python_version(),
           "platform": platform.platform()}
    if db is not None:
        out["db"] = {"schema_version": db.schema_version(),
                     "integrity": db.integrity_check()}
    if config_path and Path(config_path).exists():
        try:
            from ..core.config import load_config
            cfg = load_config(config_path)
            out["config"] = {"ok": True,
                             "fingerprints": len(cfg.fingerprints)}
        except Exception as exc:  # noqa: BLE001
            out["config"] = {"ok": False, "error": str(exc)}
    return out