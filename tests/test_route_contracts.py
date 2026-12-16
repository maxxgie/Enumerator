"""Route-contract smoke tests for both API surfaces.

Every route registered on the FastAPI app must not return 500 — with
admin credentials, with viewer credentials (mutations), or without
credentials — and no non-public route may answer 200 unauthenticated.
The manual ``API.handle`` router is covered by extracting its literal
``/api/...`` paths from source and driving them through ``handle()``:
unauthenticated calls must be 401 and authenticated GETs must not
raise or return 5xx.

Routes whose handlers require specific body keys that the generic
``{"program_id": pid}`` probe does not supply are listed in
``BODY_OVERRIDES`` with a minimally valid body instead. Add entries
there (with the required keys) rather than weakening assertions.
"""

import os
import re
import tempfile

PUBLIC_OK = ("/health", "/docs", "/redoc", "/openapi.json", "/version",
             "/login", "/sso", "/api/sso", "/favicon.ico",
             # Prometheus scrape endpoint: aggregate counters only,
             # network-restricted to 10.0.0.0/8 by nginx in production.
             "/metrics")

BODY_OVERRIDES = {
    # path -> minimal valid JSON body for dict-body handlers
}

WRITE_METHODS = {"POST", "PUT", "PATCH"}
ALL_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")


def _setup():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    from conftest import make_database

    db = make_database(os.path.join(tempfile.mkdtemp(), "routes.db"))
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _api_keys(db, admin="rc-admin", viewer="rc-viewer"):
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.auth.auth import Auth

    auth = Auth(db)
    auth.create_user(admin, f"{admin}@example.com", "Str0ng!Passw0rd",
                     role="admin")
    auth.create_user(viewer, f"{viewer}@example.com", "Str0ng!Passw0rd",
                     role="viewer")
    with db.session() as s:
        keys = {u.username: u.api_key for u in s.execute(
            select(User).where(User.username.in_([admin, viewer])
                               )).scalars().all()}
    return auth, keys[admin], keys[viewer]


def _concrete(path):
    return re.sub(r"\{[^}]+\}", "1", path)


def _is_public(path):
    return path == "/" or path.startswith(PUBLIC_OK)


def test_fastapi_routes_never_500_and_require_auth():
    from fastapi.testclient import TestClient

    from scanner.platform.api.api import create_app

    db, pid = _setup()
    auth, admin_key, viewer_key = _api_keys(db)
    app = create_app(db, auth)
    client = TestClient(app, raise_server_exceptions=False)
    admin_h = {"X-API-Key": admin_key}
    viewer_h = {"X-API-Key": viewer_key}

    routes = []
    for route in app.routes:
        methods = sorted(set(getattr(route, "methods", []) or [])
                         & set(ALL_METHODS))
        for method in methods:
            routes.append((route.path, method))
    assert len(routes) > 150, f"route enumeration broken: {len(routes)}"

    offenders = []
    for path, method in routes:
        url = f"{_concrete(path)}?program_id={pid}"
        body = BODY_OVERRIDES.get(path, {"program_id": pid})
        kwargs = {"json": body} if method in WRITE_METHODS else {}

        r = client.request(method, url, **kwargs)
        if r.status_code >= 500:
            offenders.append(f"UNAUTH {r.status_code} {method} {path}")
        elif r.status_code == 200 and not _is_public(path):
            offenders.append(f"UNAUTH-200 {method} {path} (auth bypass?)")

        r = client.request(method, url, headers=admin_h, **kwargs)
        if r.status_code >= 500:
            offenders.append(f"ADMIN {r.status_code} {method} {path}")

        if method in WRITE_METHODS:
            r = client.request(method, url, headers=viewer_h, **kwargs)
            if r.status_code >= 500:
                offenders.append(f"VIEWER {r.status_code} {method} {path}")

    db.close()
    assert not offenders, "route contract violations:\n" + "\n".join(offenders)


def test_manual_router_paths_never_500_and_require_auth():
    import scanner.platform.api.api as api_module
    from scanner.platform.api.api import API

    db, pid = _setup()
    auth, admin_key, _viewer_key = _api_keys(db, "mr-admin", "mr-viewer")
    api = API(db, auth)
    admin_h = {"X-API-Key": admin_key}

    src = open(api_module.__file__, encoding="utf-8").read()
    seg = src[src.index("def handle"):src.index("def create_app")]
    literals = sorted(set(re.findall(r'"(/api/[^"]*)"', seg)))
    assert len(literals) > 80, f"literal extraction broken: {len(literals)}"

    offenders = []
    for lit in literals:
        url = lit + ("1" if lit.endswith("/") else "") + f"?program_id={pid}"
        try:
            status, _ = api.handle("GET", url, {}, None)
            if status != 401:
                offenders.append(f"UNAUTH {status} GET {lit} (expected 401)")
        except Exception as exc:  # auth gate must run before routing
            offenders.append(f"UNAUTH-EXC GET {lit}: {exc!r}")
        try:
            status, _ = api.handle("GET", url, admin_h, None)
            if status >= 500:
                offenders.append(f"ADMIN {status} GET {lit}")
        except Exception as exc:
            offenders.append(f"ADMIN-EXC GET {lit}: {exc!r}")

    db.close()
    assert not offenders, "manual route contract violations:\n" + \
        "\n".join(offenders)
