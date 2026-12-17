"""Browser automation framework: sessions, login automation, encrypted storage
state, request/response interception, DOM analysis, screenshots, and workflow
recording/replay.

The engine is a thin, testable primitive. A ``BrowserDriver`` abstraction wraps
Playwright (default) so unit/integration tests can inject a fake driver. Secrets
are entered via ``type_secret`` handles and never stored; navigation is guarded
to in-scope http(s) hosts; storage state is encrypted at rest; every run is
audited.
"""

from __future__ import annotations

import hashlib
from typing import cast
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError

BROWSER_ACTIONS = {"navigate", "click", "type", "type_secret", "wait",
                   "screenshot"}
EVENT_KINDS = {"request", "response", "dom", "screenshot"}


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _json(value: str, default):
    try:
        return json.loads(value or "null")
    except (TypeError, ValueError):
        return default


def _redact_text(value: str, limit: int = 4000) -> str:
    text = (value or "")[:limit]
    text = re.sub(r"(?i)(authorization\s*[:=]\s*)([^\s,;]+)",
                  r"\1<redacted>", text)
    text = re.sub(r"(?i)(cookie\s*[:=]\s*)([^\n]+)", r"\1<redacted>", text)
    text = re.sub(r"(?i)(set-cookie\s*[:=]\s*)([^\n]+)",
                  r"\1<redacted>", text)
    text = re.sub(r"(?i)(password|passwd|pwd|token|secret|api_key|apikey)"
                  r"\s*[:=]\s*([^\s,;&]+)", r"\1<redacted>", text)
    return text


def _redact_headers(headers: dict | None) -> dict:
    sensitive = {"authorization", "cookie", "set-cookie", "x-api-key",
                 "api-key", "proxy-authorization"}
    out: dict = {}
    for key, value in (headers or {}).items():
        if str(key).lower() in sensitive:
            out[str(key)] = "<redacted>"
        else:
            out[str(key)] = _redact_text(str(value))
    return out


class BrowserDriver:
    """Abstract browser backend used by the engine (Playwright in production)."""

    def navigate(self, url: str) -> dict:  # pragma: no cover - interface
        raise NotImplementedError

    def click(self, selector: str) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def type(self, selector: str, text: str) -> None:  # pragma: no cover
        raise NotImplementedError

    def wait(self, ms: int) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def dom(self) -> str:  # pragma: no cover - interface
        raise NotImplementedError

    def screenshot(self) -> bytes:  # pragma: no cover - interface
        raise NotImplementedError

    def storage_state(self) -> dict:  # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - interface
        pass


class PlaywrightDriver(BrowserDriver):
    """Default driver backed by Playwright (lazy import; headless Chromium)."""

    def __init__(self, headless: bool = True, timeout_ms: int = 30000,
                 slow_mo: int = 0, storage_state: dict | None = None,
                 har_path: str | None = None):
        from playwright.sync_api import sync_playwright
        self._pw = sync_playwright().start()
        self._browser = self._pw.chromium.launch(headless=headless,
                                                  slow_mo=slow_mo)
        ctx_kwargs: dict = {"ignore_https_errors": True}
        if storage_state:
            ctx_kwargs["storage_state"] = storage_state
        if har_path:
            ctx_kwargs["record_har_path"] = har_path
            ctx_kwargs["record_har_content"] = "embed"
        self.har_path = har_path
        self._context = self._browser.new_context(**ctx_kwargs)
        self._page = self._context.new_page()
        self._page.set_default_timeout(timeout_ms)
        self._last: dict = {}
        self.requests: list[dict] = []
        self._page.on("request", lambda r: self.requests.append(
            {"url": r.url, "method": r.method,
             "resource_type": r.resource_type,
             "headers": {k: v for k, v in r.headers.items()
                         if k.lower() not in ("cookie", "authorization")}}))

    def navigate(self, url: str) -> dict:
        resp = self._page.goto(url, wait_until="domcontentloaded")
        self._last = {
            "url": self._page.url,
            "status": int(resp.status) if resp else 0,
            "headers": dict(resp.headers) if resp else {},
            "body": self._page.content()[:4000],
        }
        return self._last

    def click(self, selector: str) -> None:
        self._page.click(selector)

    def type(self, selector: str, text: str) -> None:
        self._page.fill(selector, text)

    def wait(self, ms: int) -> None:
        self._page.wait_for_timeout(int(ms))

    def dom(self) -> str:
        return self._page.content()

    def screenshot(self) -> bytes:
        return self._page.screenshot(full_page=True)

    def storage_state(self) -> dict:
        return cast(dict, self._context.storage_state())

    def close(self) -> None:
        try:
            # Closing the context finalizes any HAR recording.
            try:
                self._context.close()
            except Exception:
                pass
            self._browser.close()
        finally:
            self._pw.stop()


@dataclass
class BrowserAutomationEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> BrowserAutomationEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)))

    def _cfg(self) -> dict:
        data = self.cfg or {}
        nested = data.get("browser") if isinstance(
            data.get("browser"), dict) else {}
        settings = data.get("settings") if isinstance(
            data.get("settings"), dict) else {}
        return {"browser": nested, "settings": settings, "root": data}

    def _conf(self, name: str, default):
        cfg = self._cfg()
        if name in cfg["browser"]:
            return cfg["browser"][name]
        flat = f"browser_{name}"
        if flat in cfg["root"]:
            return cfg["root"][flat]
        if flat in cfg["settings"]:
            return cfg["settings"][flat]
        return default

    def _audit(self) -> AuditLog:
        return AuditLog(self._conf("audit_log", "reports/audit.jsonl"))

    def _guard_url(self, url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ScopeError(f"blocked non-http(s) navigation: {url}")
        host = (parts.hostname or "").lower()
        if not host:
            raise ScopeError(f"invalid navigation URL: {url}")
        if not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope navigation target: {host}")
        if not self._conf("allow_private", False) and _is_private(host):
            raise ScopeError(f"blocked private/loopback target: {host}")
        return host

    # ---- sessions & workflows ---------------------------------------------

    def new_session(self, profile_id: int | None = None,
                    storage_state: dict | str | None = None) -> dict:
        if storage_state is None:
            encrypted = ""
        else:
            from ...core.crypto_store import encrypt_text
            text = storage_state if isinstance(storage_state, str) else json.dumps(
                storage_state)
            encrypted = encrypt_text(text)
        session_id = self.db.create_browser_session(
            self.program_id, profile_id=profile_id, storage_state=encrypted)
        self.db.add_history(self.program_id, "browser_session_created", "cli",
                            {"session_id": session_id,
                             "profile_id": profile_id})
        self._audit().write("browser_session_created",
                            program_id=self.program_id,
                            session_id=session_id, profile_id=profile_id)
        return self.db.get_browser_session(self.program_id, session_id) or {}

    def record(self, name: str, actions: list) -> dict:
        """Persist a recorded workflow from a list of action steps."""
        steps = [self._normalize_step(step) for step in (actions or [])]
        workflow_id = self.db.create_workflow(self.program_id, name, steps)
        self.db.add_history(self.program_id, "browser_workflow_recorded", "cli",
                            {"workflow_id": workflow_id, "name": name,
                             "steps": len(steps)})
        self._audit().write("browser_workflow_recorded",
                            program_id=self.program_id,
                            workflow_id=workflow_id, name=name,
                            steps=len(steps))
        return self.db.get_workflow(self.program_id, workflow_id) or {}

    @staticmethod
    def _normalize_step(step: dict) -> dict:
        if not isinstance(step, dict):
            return {}
        action = str(step.get("action") or step.get("type") or "").lower()
        out = {"action": action}
        for key in ("selector", "url", "text", "ms", "handle", "name"):
            if key in step:
                out[key] = step[key]
        return out

    # ---- execution ---------------------------------------------------------

    def _default_driver(self, storage_state: dict | None = None) -> BrowserDriver:
        return PlaywrightDriver(
            headless=bool(self._conf("headless", True)),
            timeout_ms=int(self._conf("timeout_ms", 30000)),
            slow_mo=int(self._conf("slow_mo", 0)),
            storage_state=storage_state)

    def _resolve_secret(self, handle: str, secrets: dict | None) -> str:
        if secrets and handle in secrets:
            return str(secrets[handle])
        directory = str(self._conf("secret_dir", "") or "")
        if directory:
            path = Path(directory) / handle
            if path.is_file():
                return path.read_text(encoding="utf-8").strip()
        raise ValueError(f"secret handle not provided: {handle}")

    def _emit(self, run_id: int, kind: str, payload: dict,
              evidence_id: str = "") -> dict:
        self.db.record_browser_event(run_id, kind, payload, evidence_id)
        return {"kind": kind, "evidence_id": evidence_id}

    def run(self, workflow_id: int | None = None, steps: list | None = None,
            session_id: int | None = None, driver: BrowserDriver | None = None,
            secrets: dict | None = None, screenshot_dir: str | None = None
            ) -> dict:
        if workflow_id is not None:
            workflow = self.db.get_workflow(self.program_id, int(workflow_id))
            if workflow is None:
                raise ValueError(f"unknown workflow: {workflow_id}")
            steps = workflow["steps"]
        steps = [self._normalize_step(s) for s in (steps or [])]
        # Pre-guard every navigation before any driver/browser is created so an
        # out-of-scope workflow fails fast without launching Chromium.
        for step in steps:
            if step.get("action") == "navigate":
                self._guard_url(str(step.get("url") or ""))
        if session_id is None:
            session = self.new_session()
            session_id = int(session["id"])
        else:
            session = self.db.get_browser_session(self.program_id, int(session_id)) or {}
            if session is None:
                raise ValueError(f"unknown browser session: {session_id}")
        owns_driver = driver is None
        driver = driver or self._default_driver()
        run_id = self.db.create_browser_run(int(session_id), workflow_id,
                                            "running")
        shots_dir = Path(screenshot_dir or
                         str(self._conf("screenshot_dir",
                                        "reports/browser"))) / str(run_id)
        events: list[dict] = []
        status = "completed"
        try:
            for index, step in enumerate(steps):
                action = step.get("action")
                if action == "navigate":
                    url = str(step.get("url") or "")
                    self._guard_url(url)
                    response = driver.navigate(url)
                    events.append(self._emit(run_id, "request", {
                        "url": _redact_text(url),
                        "status": int(response.get("status") or 0),
                        "headers": _redact_headers(response.get("headers")),
                    }, _sha(json.dumps(response, default=str, sort_keys=True))))
                    events.append(self._emit(run_id, "response", {
                        "url": _redact_text(url),
                        "body": _redact_text(str(response.get("body") or "")),
                    }))
                    events.append(self._emit(run_id, "dom", {
                        "url": _redact_text(url),
                        "dom": _redact_text(driver.dom()),
                    }, _sha(driver.dom())))
                    shot = self._save_screenshot(driver, shots_dir, index)
                    if shot:
                        events.append(self._emit(run_id, "screenshot", shot,
                                                 shot["evidence_id"]))
                elif action == "click":
                    driver.click(str(step.get("selector") or ""))
                elif action == "type":
                    driver.type(str(step.get("selector") or ""),
                                str(step.get("text") or ""))
                elif action == "type_secret":
                    handle = str(step.get("handle") or "")
                    value = self._resolve_secret(handle, secrets)
                    driver.type(str(step.get("selector") or ""), value)
                elif action == "wait":
                    driver.wait(int(step.get("ms") or 0))
                elif action == "screenshot":
                    shot = self._save_screenshot(driver, shots_dir, index)
                    if shot:
                        events.append(self._emit(run_id, "screenshot", shot,
                                                 shot["evidence_id"]))
                else:
                    raise ValueError(f"unknown browser action: {action}")
            # capture final post-workflow DOM + screenshot (e.g. logged-in view)
            events.append(self._emit(run_id, "dom", {
                "url": _redact_text(getattr(driver, "url", "")),
                "dom": _redact_text(driver.dom()),
            }, _sha(driver.dom())))
            final_shot = self._save_screenshot(driver, shots_dir,
                                               len(steps))
            if final_shot:
                events.append(self._emit(run_id, "screenshot", final_shot,
                                         final_shot["evidence_id"]))
        except Exception as exc:
            status = "failed"
            self.db.record_browser_event(run_id, "error",
                                         {"error": str(exc)})
            raise
        finally:
            if owns_driver:
                driver.close()
            self.db.finish_browser_run(run_id, status)
        self.db.add_history(self.program_id, "browser_run_finished", "cli",
                            {"run_id": run_id, "status": status,
                             "events": len(events)})
        self._audit().write("browser_run_finished",
                            program_id=self.program_id, run_id=run_id,
                            status=status, events=len(events))
        return {"run_id": run_id, "session_id": int(session_id),
                "workflow_id": workflow_id, "status": status,
                "events": len(events),
                "screenshots": sum(1 for e in events
                                   if e["kind"] == "screenshot")}

    def authenticated_crawl(self, seed_url: str, identity_name: str | None = None,
                            profile_id: int | None = None, max_pages: int = 25,
                            driver: BrowserDriver | None = None) -> dict:
        """Crawl behind login: resolve identity (storage state + cookies),
        follow same-host links, and persist every rendered XHR/fetch/WS/
        GraphQL request as an endpoint so downstream engines can test the
        authenticated surface. Returns crawl stats."""
        from ...platform.auth.identity import IdentityPool

        self._guard_url(seed_url)
        pool = IdentityPool(self.db, self.program_id)
        identity = None
        if identity_name:
            identity = pool.get(identity_name)
            if identity is None:
                raise ValueError(f"unknown identity: {identity_name}")
        elif profile_id is not None:
            identity = pool.get_by_id(int(profile_id))
        storage_state = None
        if identity is not None:
            import asyncio as _asyncio
            try:
                _asyncio.run(pool.ensure_session(identity))
            except RuntimeError:
                pass  # already in an event loop; cookies/state still usable
            storage_state = identity.storage_state_for_browser()
        owns_driver = driver is None
        driver = driver or self._default_driver(storage_state=storage_state)
        run_id = self.db.create_browser_run(
            int(self.new_session(profile_id)["id"]), None, "running")
        seen: set[str] = set()
        queue: list[str] = [seed_url]
        pages = requests_seen = endpoints = 0
        host = urlsplit(seed_url).hostname or ""
        try:
            while queue and pages < max_pages:
                url = queue.pop(0)
                if url in seen:
                    continue
                seen.add(url)
                try:
                    self._guard_url(url)
                except Exception:
                    continue
                before = len(getattr(driver, "requests", []) or [])
                try:
                    driver.navigate(url)
                except Exception:
                    continue
                pages += 1
                reqs = (getattr(driver, "requests", []) or [])[before:]
                requests_seen += len(reqs)
                for req in reqs:
                    rurl = req.get("url") or ""
                    if not rurl or (urlsplit(rurl).hostname or "") != host:
                        continue
                    parsed = urlsplit(rurl)
                    self.db.add_endpoint(
                        self.program_id, req.get("method", "GET"), parsed.path,
                        [], "unknown", [], "authenticated-browser-crawl", None)
                    endpoints += 1
                dom = ""
                try:
                    dom = driver.dom() or ""
                except Exception:
                    pass
                for href in re.findall(r'href=["\']([^"\']+)["\']', dom)[:100]:
                    nxt = urljoin(url, href)
                    if nxt not in seen and (urlsplit(nxt).hostname or "") == host:
                        queue.append(nxt)
        finally:
            if owns_driver:
                try:
                    driver.close()
                except Exception:
                    pass
            self.db.finish_browser_run(run_id, "completed")
        return {"run_id": run_id, "pages": pages, "requests": requests_seen,
                "endpoints": endpoints,
                "identity": identity.name if identity else None}

    def _save_screenshot(self, driver: BrowserDriver, shots_dir: Path,
                         index: int) -> dict | None:
        try:
            data = driver.screenshot()
        except Exception:
            return None
        if not data:
            return None
        shots_dir.mkdir(parents=True, exist_ok=True)
        path = shots_dir / f"step_{index:03d}.png"
        path.write_bytes(data)
        return {"path": str(path), "evidence_id": _sha(
            data.hex() + str(index))}


def _is_private(host: str) -> bool:
    import ipaddress
    import socket
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True
    return False