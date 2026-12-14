"""GUI realtime helpers: WebSocket connection management and row
normalization for platform API envelopes. Extracted from
scanner/gui_server.py.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import WebSocket


class WebSocketManager:
    """Manages WebSocket connections for live updates."""

    def __init__(self):
        self.active_connections: list[WebSocket] = []
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        async with self._lock:
            self.active_connections.append(websocket)

    async def disconnect(self, websocket: WebSocket):
        async with self._lock:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)

    async def broadcast(self, message: dict[str, Any]):
        """Broadcast a message to all connected clients."""
        async with self._lock:
            dead = []
            for ws in self.active_connections:
                try:
                    await ws.send_text(json.dumps(message))
                except Exception:
                    dead.append(ws)
            for ws in dead:
                if ws in self.active_connections:
                    self.active_connections.remove(ws)

    async def send_personal(self, websocket: WebSocket, message: dict[str, Any]):
        try:
            await websocket.send_text(json.dumps(message))
        except Exception:
            await self.disconnect(websocket)


ws_manager = WebSocketManager()

_ROWS_KEYS = (
    "data", "items", "results", "rows", "entries", "findings", "assets",
    "targets", "programs", "jobs", "workers", "relations", "history",
    "timeline", "urls", "endpoints", "params", "forms", "specs", "tests",
    "profiles", "map", "records", "certs", "technologies", "services",
    "ports", "exposures", "banners", "candidates", "modules", "runs",
    "evidence", "reports", "schedules", "integrations", "logs", "events",
    "scores", "changes", "subdomains", "applications", "notes", "members",
    "flows", "observations", "files", "secrets", "libraries", "stacks",
    "graph", "rules", "scope",
)


def _normalize_rows(payload: Any) -> tuple[list, int]:
    """Coerce an arbitrary platform API response into (rows, total)."""
    if isinstance(payload, list):
        return payload, len(payload)
    if isinstance(payload, dict):
        for key in _ROWS_KEYS:
            value = payload.get(key)
            if isinstance(value, list):
                total = (value and len(value)) or 0
                if isinstance(payload.get("meta"), dict) and isinstance(
                        payload["meta"].get("total"), int):
                    total = payload["meta"]["total"]
                return value, total
        # A non-empty dict with no list envelope is a single metric/record row.
        if payload:
            return [payload], 1
    return [], 0

