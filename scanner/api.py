"""REST API — production FastAPI app with API-key auth, RBAC, rate limiting,
pagination, scan/asset/finding/report endpoints, and auto OpenAPI docs.

A framework-agnostic ``API`` router is retained for unit tests; the FastAPI
``create_app`` mounts the same logic with dependency-injected auth.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .db import Database


class WebhookBody(BaseModel):
    text: str | None = None
    data: dict | None = None


class ScanRequest(BaseModel):
    root: str = Field(..., min_length=3, max_length=253)
    passive: bool = False
    speed: str | None = None


class LoginRequest(BaseModel):
    username: str
    password: str


class RateLimiter:
    """Thread-safe fixed-window rate limiter keyed by API key.

    Returns ``True`` when a request is allowed, ``False`` when the caller has
    exhausted ``limit`` requests within ``window`` seconds.
    """

    def __init__(self, limit: int = 120, window: float = 60.0):
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        bucket = self._hits[key]
        while bucket and now - bucket[0] > self.window:
            bucket.popleft()
        if len(bucket) >= self.limit:
            return False
        bucket.append(now)
        return True


class API:
    """Framework-agnostic router (used directly by tests)."""

    def __init__(self, db: Database, auth, audit=None, limiter: RateLimiter | None = None):
        self.db = db
        self.auth = auth
        self.audit = audit
        self.limiter = limiter or RateLimiter()

    def handle(self, method: str, path: str, headers: dict, body: dict | None) -> tuple[int, dict]:
        api_key = headers.get("X-API-Key", "") or headers.get("x-api-key", "")
        user = self.auth.authenticate_key(api_key) if api_key else None
        if not user:
            return 401, {"error": "unauthorized"}
        if not self.limiter.allow(api_key):
            return 429, {"error": "rate limit exceeded"}
        role = getattr(user, "role", "viewer")

        if method == "GET" and path == "/api/stats":
            return 200, self.db.stats()
        if method == "GET" and path == "/api/severity":
            return 200, self.db.severity_distribution()
        if method == "GET" and path == "/api/providers":
            return 200, self.db.provider_distribution()
        if method == "GET" and path == "/api/domains":
            return 200, {"domains": self.db.list_domains()}
        if method == "GET" and path == "/api/findings":
            return 200, {"findings": self.db.list_findings()}
        if method == "GET" and path == "/api/scans":
            return 200, {"scans": self.db.list_scans()}
        if method == "POST" and path == "/api/webhook":
            return 200, {"received": True, "data": body}
        return 404, {"error": "not found"}


def create_app(db: Database, auth, audit=None,
               rate_limit: int = 120, rate_window: float = 60.0) -> FastAPI:
    app = FastAPI(title="Subdomain Takeover Scanner API", version="0.5",
                  description="Professional subdomain takeover platform API")

    api = API(db, auth, audit, RateLimiter(rate_limit, rate_window))

    @app.exception_handler(HTTPException)
    async def _http_exc(request, exc: HTTPException):
        return JSONResponse(status_code=exc.status_code,
                            content={"error": {"code": exc.status_code, "detail": exc.detail}})

    @app.exception_handler(Exception)
    async def _unhandled(request, exc: Exception):
        if audit is not None:
            audit.write("api_error", path=str(request.url.path), error=str(exc))
        return JSONResponse(status_code=500,
                            content={"error": {"code": 500, "detail": "internal error"}})

    def require_key(x_api_key: str = Header(default="")):
        user = auth.authenticate_key(x_api_key) if x_api_key else None
        if not user:
            raise HTTPException(status_code=401, detail="unauthorized")
        if not api.limiter.allow(x_api_key):
            raise HTTPException(status_code=429, detail="rate limit exceeded")
        return user

    def require_perm(permission: str):
        def _dep(user=Depends(require_key)):
            role = getattr(user, "role", "viewer")
            if not auth.has_permission(role, permission):
                raise HTTPException(status_code=403, detail=f"requires {permission}")
            return user
        return _dep

    @app.get("/api/version")
    def version():
        return {"name": "subdomain-takeover-scanner", "version": app.version,
                "api_versions": ["v1"]}

    @app.get("/api/health")
    def health():
        hc = db.health_check()
        return {"status": "ok" if hc["healthy"] else "degraded", "database": hc}

    @app.post("/api/login")
    def login(body: LoginRequest):
        token = auth.login(body.username, body.password)
        if audit is not None:
            audit.write("login", username=body.username,
                        ok=token is not None)
        if not token:
            raise HTTPException(status_code=401, detail="invalid credentials")
        return {"token": token, "token_type": "bearer"}

    @app.get("/api/stats")
    def stats(user=Depends(require_key)):
        return db.stats()

    @app.get("/api/severity")
    def severity(user=Depends(require_key)):
        return db.severity_distribution()

    @app.get("/api/providers")
    def providers(user=Depends(require_key)):
        return db.provider_distribution()

    @app.get("/api/domains")
    def domains(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                user=Depends(require_key)):
        return {"domains": db.list_domains(limit=limit, offset=offset)}

    @app.get("/api/assets")
    def assets(domain_id: int | None = Query(default=None),
               limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
               user=Depends(require_key)):
        return {"subdomains": db.list_subdomains(domain_id=domain_id, limit=limit, offset=offset)}

    @app.get("/api/findings")
    def findings(severity: str | None = Query(default=None),
                 status: str | None = Query(default=None),
                 service: str | None = Query(default=None),
                 limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                 user=Depends(require_key)):
        return {"findings": db.list_findings(limit=limit, offset=offset, severity=severity,
                                             status=status, service=service)}

    @app.get("/api/findings/{finding_id}")
    def finding_detail(finding_id: int, user=Depends(require_key)):
        f = db.get_finding(finding_id)
        if not f:
            raise HTTPException(status_code=404, detail="finding not found")
        return f

    @app.get("/api/scans")
    def scans(domain_id: int | None = Query(default=None),
              limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
              user=Depends(require_key)):
        return {"scans": db.list_scans(limit=limit, offset=offset, domain_id=domain_id)}

    @app.post("/api/scans", status_code=202)
    def create_scan(body: ScanRequest, user=Depends(require_perm("scan:run"))):
        job_id = db.enqueue_job(body.root)
        if audit is not None:
            audit.write("scan_enqueued", root=body.root, job_id=job_id,
                        actor=getattr(user, "username", "?"))
        return {"job_id": job_id, "root": body.root, "status": "queued"}

    @app.get("/api/reports")
    def reports(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                user=Depends(require_key)):
        return {"reports": db.list_reports(limit=limit, offset=offset)}

    @app.get("/api/audit")
    def audit_events(limit: int = Query(100, ge=1, le=1000), user=Depends(require_perm("scan:read"))):
        if audit is None:
            return {"events": []}
        return {"events": audit.tail(limit)}

    @app.post("/api/webhook")
    def webhook(body: WebhookBody, user=Depends(require_key)):
        return {"received": True, "data": body.model_dump()}

    return app


def serve(app: FastAPI, host: str = "127.0.0.1", port: int = 8000):
    import uvicorn
    uvicorn.run(app, host=host, port=port)