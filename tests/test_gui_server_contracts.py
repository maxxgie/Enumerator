"""Route-contract tests for scanner.gui_server.create_gui_app.

The GUI server mounts the platform API under /api and adds ~110 cookie-session
routes on the same app. This test enumerates every HTTP route (outer app +
mounted /api app), then asserts:

- unauthenticated requests never 500 and only public paths return 200;
- an authenticated admin (cookie from /gui/setup) never triggers a 500;
- an authenticated viewer never triggers a 500 on write methods.

WebSocket routes have no .methods and are covered by the websocket contract
test instead. Updater check/download perform outbound network calls and
return 502 by design; they are asserted for auth-gating only.
"""

import os
import re
import tempfile

from fastapi.testclient import TestClient
from starlette.routing import Mount

PUBLIC_OK_PREFIXES = ("/health", "/api/docs", "/api/redoc", "/api/openapi.json", "/docs")
PUBLIC_OK_EXACT = {
    "/api/gui/login",
    "/api/gui/logout",
    "/api/gui/setup",
    "/api/health",
    "/api/version",
    "/api/metrics",
    "/api/sso/providers",
    # The platform app registers /api-prefixed routes; mounted under /api the
    # same public handler is also reachable at the double prefix.
    "/api/api/sso/providers",
    "/openapi.json",
}
# Outbound-network endpoints: 502-by-design, asserted for auth-gating only.
NETWORK_ONLY = {"/api/gui/updater/check", "/api/gui/updater/download"}
# Routes whose invocation would destroy the test session or delete fixture
# users/programs; asserted for auth-gating in the unauthenticated pass only.
SKIP_PATHS = {"/api/gui/logout", "/api/gui/account/sessions/revoke-all"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _setup(tmp: str):
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    cfg_path = os.path.join(tmp, "config.yaml")
    audit_path = os.path.join(tmp, "audit.jsonl")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(f"settings:\n  audit_log: {audit_path}\n")

    from scanner.gui_server import create_gui_app

    app = create_gui_app(
        db_path=os.path.join(tmp, "gui.db"),
        config_path=cfg_path,
        dist_dir=os.path.join(tmp, "dist"),
    )
    return app


def _routes(app) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []

    def add(prefix: str, route) -> None:
        path = prefix + (getattr(route, "path", "") or "")
        for method in getattr(route, "methods", None) or set():
            if method in WRITE_METHODS or method == "GET":
                out.append((method, path))

    for route in app.routes:
        if isinstance(route, Mount):
            for sub in route.app.routes:
                add(route.path, sub)
        else:
            add("", route)
    return sorted(set(out))


def _concrete(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "1", path)


def _call(client: TestClient, method: str, path: str):
    url = _concrete(path)
    if method == "GET":
        return client.get(url + "?program_id=1")
    return client.request(method, url, json={"program_id": 1})


def test_gui_app_routes_never_500_and_require_auth():
    tmp = tempfile.mkdtemp()
    app = _setup(tmp)
    routes = _routes(app)
    assert len(routes) > 200, f"expected full route inventory, got {len(routes)}"

    # --- unauthenticated -------------------------------------------------
    anon = TestClient(app, raise_server_exceptions=False)
    offenders = []
    for method, path in routes:
        resp = _call(anon, method, path)
        if resp.status_code >= 500 or (resp.status_code == 200 and not (
            path.startswith(PUBLIC_OK_PREFIXES) or path in PUBLIC_OK_EXACT
        )):
            offenders.append((method, path, resp.status_code))
    assert not offenders, f"unauthenticated offenders: {offenders}"

    # --- admin session via first-run setup -------------------------------
    admin = TestClient(app, raise_server_exceptions=False)
    setup_resp = admin.post(
        "/api/gui/setup",
        json={
            "username": "gui-admin",
            "email": "admin@example.com",
            "password": "Str0ng!Passw0rd",
        },
    )
    assert setup_resp.status_code == 200, setup_resp.text

    # Create the viewer now, while the admin session is fresh (the admin
    # enumeration below must not depend on session state it may disturb).
    create_resp = admin.post(
        "/api/gui/users",
        json={
            "username": "gui-viewer",
            "email": "viewer@example.com",
            "password": "Str0ng!Passw0rd",
            "role": "viewer",
        },
    )
    assert create_resp.status_code == 200, create_resp.text

    viewer = TestClient(app, raise_server_exceptions=False)
    login_resp = viewer.post(
        "/api/gui/login",
        json={"username": "gui-viewer", "password": "Str0ng!Passw0rd"},
    )
    assert login_resp.status_code == 200, login_resp.text

    def _skipped(method: str, path: str) -> bool:
        if path in NETWORK_ONLY or path in SKIP_PATHS:
            return True
        return method == "DELETE" and ("{user_id}" in path or "{program_id}" in path)

    offenders = []
    for method, path in routes:
        if _skipped(method, path):
            continue
        resp = _call(admin, method, path)
        if resp.status_code >= 500:
            offenders.append((method, path, resp.status_code, resp.text[:200]))
    assert not offenders, f"admin offenders: {offenders}"

    # Network-only endpoints must still be auth-gated (401 without cookie).
    for method, path in routes:
        if path in NETWORK_ONLY:
            assert anon.request(method, _concrete(path), json={}).status_code == 401

    # --- viewer session: writes never 500 --------------------------------
    offenders = []
    for method, path in routes:
        if method not in WRITE_METHODS or _skipped(method, path):
            continue
        resp = _call(viewer, method, path)
        if resp.status_code >= 500:
            offenders.append((method, path, resp.status_code, resp.text[:200]))
    assert not offenders, f"viewer offenders: {offenders}"
