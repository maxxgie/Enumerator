"""REST API — production FastAPI app with API-key auth, RBAC, rate limiting,
pagination, scan/asset/finding/report endpoints, and auto OpenAPI docs.

A framework-agnostic ``API`` router is retained for unit tests; the FastAPI
``create_app`` mounts the same logic with dependency-injected auth.
"""

from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from typing import Any

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Path,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from ...core.db import AutoWorkflowRun, Database, Job, ProgramStatusError
from ...version import VERSION


class WebhookBody(BaseModel):
    text: str | None = None
    data: dict | None = None


class ProgramIn(BaseModel):
    name: str
    platform: str = "private"
    url: str = ""
    notes: str = ""


class ProgramUpdateIn(BaseModel):
    name: str | None = None
    platform: str | None = None
    url: str | None = None
    notes: str | None = None
    status: str | None = None


class ScopeRuleIn(BaseModel):
    kind: str = "allow"
    target_type: str = "domain"
    value: str
    source: str = "manual"


class NoteIn(BaseModel):
    body: str
    tags: list[str] = Field(default_factory=list)
    asset_id: int | None = None


class MemberIn(BaseModel):
    user_id: int
    role: str = "researcher"


class ScanRequest(BaseModel):
    root: str = Field(..., min_length=3, max_length=253)
    passive: bool = False
    speed: str | None = None
    program_id: int | None = None


class LoginRequest(BaseModel):
    username: str
    password: str


class TargetIn(BaseModel):
    program_id: int
    value: str = Field(..., min_length=1, max_length=253)
    type: str = "subdomain"
    owner: str = ""
    criticality: int = 0
    metadata: dict = Field(default_factory=dict)


class FindingIn(BaseModel):
    scan_id: int
    program_id: int | None = None
    subdomain: str
    status: str = "vulnerable"
    service: str | None = None
    final_target: str | None = None
    confidence: float = 0.5
    http_status: int | None = None
    evidence: dict = Field(default_factory=dict)
    risk: dict = Field(default_factory=dict)
    validation: dict = Field(default_factory=dict)


class AuthProfileIn(BaseModel):
    name: str
    auth_type: str = "cookie"
    credentials: dict
    refresh_url: str | None = None
    refresh_method: str = "POST"
    refresh_body: dict | None = None
    refresh_headers: dict | None = None


class AuthProfileUpdate(BaseModel):
    name: str | None = None
    credentials: dict | None = None
    is_active: bool | None = None
    refresh_url: str | None = None
    refresh_method: str | None = None
    refresh_body: dict | None = None
    refresh_headers: dict | None = None


class WorkflowRunIn(BaseModel):
    program_id: int
    root: str
    modules: list[str] = Field(default_factory=list)
    force: bool = False
    checks: list[str] = Field(default_factory=list)


class SecurityRunIn(BaseModel):
    program_id: int
    root: str
    checks: list[str] = Field(default_factory=list)
    assets: list[str] = Field(default_factory=list)
    force: bool = False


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

    def __init__(self, db: Database, auth, audit=None, limiter: RateLimiter | None = None,
                 cfg=None):
        self.db = db
        self.auth = auth
        self.audit = audit
        self.limiter = limiter or RateLimiter()
        self.cfg = cfg.model_dump() if hasattr(cfg, "model_dump") else cfg

    @staticmethod
    def _program_id(method: str, path: str, query: dict,
                    body: dict | None) -> int | None:
        match = re.match(r"^/api/programs/(\d+)", path)
        if match:
            return int(match.group(1))
        raw = (query.get("program_id") or [None])[0]
        if raw is not None:
            try:
                return int(raw)
            except (TypeError, ValueError):
                return None
        if isinstance(body, dict) and body.get("program_id") is not None:
            try:
                return int(body["program_id"])
            except (TypeError, ValueError):
                return None
        return None

    def _check_access(self, user, method: str, path: str, query: dict,
                      body: dict | None) -> None:
        pid = self._program_id(method, path, query, body)
        if pid is None:
            return
        role = getattr(user, "role", "viewer")
        permission = "scan:run" if method in ("POST", "PUT", "PATCH", "DELETE") else None
        if path.endswith("/members") and method == "POST":
            permission = "program:invite"
        self.db.ensure_program_access(pid, user.id, permission, role)
        if permission and not re.match(r"^/api/programs/\d+$", path):
            self.db.ensure_program_active(pid)

    def handle(self, method: str, path: str, headers: dict, body: dict | None) -> tuple[int, Any]:
        from urllib.parse import parse_qs, urlparse
        parsed = urlparse(path)
        query = parse_qs(parsed.query)

        def _q(name: str) -> str | None:
            values = query.get(name)
            return values[0] if values else None

        path = parsed.path
        api_key = headers.get("X-API-Key", "") or headers.get("x-api-key", "")
        user = self.auth.authenticate_key(api_key) if api_key else None
        if not user:
            return 401, {"error": "unauthorized"}
        if not self.limiter.allow(api_key):
            return 429, {"error": "rate limit exceeded"}
        role = getattr(user, "role", "viewer")
        try:
            self._check_access(user, method, path, query, body)
        except PermissionError as exc:
            return 403, {"error": str(exc)}
        except ProgramStatusError as exc:
            return 403, {"error": str(exc)}
        except Exception as exc:
            return 404, {"error": str(exc)}

        if method == "GET" and path == "/api/programs":
            status = _q("status")
            if role == "admin":
                rows = self.db.list_programs(status)
            else:
                rows = self.db.list_programs_for_user(user.id, role, status)
            return 200, {"programs": rows}
        if method == "POST" and path == "/api/programs":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            b = body or {}
            try:
                pid: Any = self.db.create_program(
                    b["name"], b.get("platform", "private"), b.get("url", ""),
                    b.get("notes", ""), actor=getattr(user, "username", "api"),
                    creator_user_id=user.id)
            except Exception as exc:
                if ("UNIQUE constraint failed" in str(exc)
                        or exc.__class__.__name__ == "IntegrityError"):
                    return 409, {"error":
                                 f"a program named '{b.get('name')}' already exists"}
                raise
            return 201, self.db.get_program(pid)
        match = re.match(r"^/api/programs/(\d+)$", path)
        if match and method == "GET":
            pid = int(match.group(1))
            p = self.db.get_program(pid)
            if not p:
                return 404, {"error": "program not found"}
            p["scope"] = self.db.list_scope_rules(pid)
            return 200, p
        match = re.match(r"^/api/programs/(\d+)/export$", path)
        if match and method == "GET":
            data: Any = self.db.export_program(int(match.group(1)))
            return (200, data) if data else (404, {"error": "program not found"})
        match = re.match(r"^/api/programs/(\d+)/members$", path)
        if match and method == "GET":
            return 200, {"members": self.db.list_program_members(
                int(match.group(1)))}
        if match and method == "POST":
            b = body or {}
            mid = self.db.add_program_member(int(match.group(1)),
                                             int(b["user_id"]),
                                             b.get("role", "researcher"))
            self.db.add_history(int(match.group(1)), "member_added",
                                getattr(user, "username", "api"),
                                {"user_id": b["user_id"],
                                 "role": b.get("role", "researcher")})
            return 201, {"id": mid}
        if method == "GET" and path == "/api/parameters":
            pid = int(_q("program_id") or "0")
            risk = _q("risk")
            location = _q("location")
            category = _q("category")
            return 200, {"parameters": self.db.list_parameter_intel(
                pid, risk=risk, location=location, category=category)}
        if method == "GET" and path == "/api/parameters/stats":
            pid = int(_q("program_id") or "0")
            return 200, self.db.parameter_intel_stats(pid)
        if method == "POST" and path == "/api/parameters/collect":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..intel.param_intel import ParameterIntelligenceEngine
            b = body or {}
            engine: Any = ParameterIntelligenceEngine.for_program(
                self.db, int(b["program_id"]))
            return 200, {"result": engine.run()}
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
        if method == "POST" and path == "/api/targets":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            b = body or {}
            tid = self.db.upsert_target(
                int(b["program_id"]), str(b["value"]), b.get("type", "subdomain"),
                b.get("owner", ""), int(b.get("criticality", 0)),
                b.get("metadata") or {})
            return 201, {"id": tid}
        if method == "POST" and path == "/api/findings":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            b = body or {}
            fid: Any = self.db.record_finding(int(b["scan_id"]), b,
                                         b.get("program_id"))
            return 201, {"id": fid}
        if method == "POST" and path == "/api/findings/promote":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ...risk.findings import FindingWorkflow
            b = body or {}
            candidate = self.db.get_vuln_candidate(
                int(b["program_id"]), int(b["candidate_id"]))
            if candidate is None:
                return 404, {"error": "unknown candidate"}
            finding: Any = FindingWorkflow(self.db).promote_candidate(
                candidate, program_id=int(b["program_id"]),
                evidence_id=str(b.get("evidence_id") or ""))
            return 201, {"finding": finding}
        if method == "GET" and path.startswith("/api/findings/"):
            parts = path.strip("/").split("/")
            if len(parts) == 3 and parts[2].isdigit():
                return 200, {"finding": self.db.get_finding(int(parts[2]))}
            if (len(parts) == 4 and parts[2].isdigit()
                    and parts[3] == "evidence"):
                return 200, {"evidence": self.db.list_finding_evidence(
                    int(parts[2]))}
        if (method == "POST" and path.startswith("/api/findings/")
                and path.endswith("/transition")):
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ...risk.findings import FindingWorkflow, WorkflowError
            parts = path.strip("/").split("/")
            b = body or {}
            try:
                finding = FindingWorkflow(self.db).transition(
                    int(parts[2]), str(b["target"]),
                    actor=str(b.get("actor") or "api"),
                    note=str(b.get("note") or ""))
            except (WorkflowError, ValueError) as exc:
                return 400, {"error": str(exc)}
            return 200, {"finding": finding}
        if method == "GET" and path == "/api/evidence":
            pid = int(_q("program_id") or "0")
            kind = _q("kind")
            tag = _q("tag")
            from ..vuln.evidence import EvidenceStore
            return 200, {"evidence": EvidenceStore.for_program(
                self.db, pid).list(kind=kind, tag=tag)}
        if method == "POST" and path == "/api/evidence":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            import base64

            from ..vuln.evidence import EvidenceStore
            b = body or {}
            data = None
            if b.get("content_b64"):
                data = base64.b64decode(b["content_b64"])
            try:
                row: Any = EvidenceStore.for_program(
                    self.db, int(b["program_id"])).add(
                    str(b.get("kind") or "file"), data=data,
                    path=b.get("path"), tags=b.get("tags") or [],
                    metadata=b.get("metadata") or {},
                    finding_id=b.get("finding_id"))
            except (ValueError, OSError) as exc:
                return 400, {"error": str(exc)}
            return 201, {"evidence": row}
        if method == "GET" and path == "/api/reports":
            fid = _q("finding_id")
            from ...reporting.bugcrowd import BugcrowdReportBuilder
            fid_int = int(fid) if fid else None
            return 200, {"reports": self.db.list_finding_reports(
                finding_id=fid_int)}
        if method == "POST" and path == "/api/reports":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ...reporting.bugcrowd import BugcrowdReportBuilder
            b = body or {}
            try:
                finding = self.db.get_finding(int(b["finding_id"]))
                if finding is None:
                    return 404, {"error": "unknown finding"}
                pid = finding.get("program_id") or int(b.get("program_id") or 1)
                out = BugcrowdReportBuilder.for_program(
                    self.db, pid).generate(
                    int(b["finding_id"]), fmt=b.get("format"),
                    template_name=b.get("template"))
            except (ValueError, OSError) as exc:
                return 400, {"error": str(exc)}
            return 201, {"report": out}
        if method == "GET" and path == "/api/tech":
            pid = _q("program_id")
            category = _q("category")
            if pid:
                asset_ids = {a["id"] for a in self.db.list_network_assets(
                    int(pid))}
                links = [r for r in self.db.list_tech_assets()
                         if r["asset_id"] in asset_ids]
                return 200, {"tech": links}
            return 200, {"tech": self.db.list_technologies(category=category)}
        if method == "GET" and path == "/api/kb":
            pid = _q("program_id")
            kind = _q("kind")
            tag = _q("tag")
            q = _q("q")
            from ..intel.kb import KBStore
            store = KBStore.for_program(
                self.db, int(pid) if pid else 0)
            if q:
                return 200, {"kb": store.search(
                    q, kind=kind, tag=tag,
                    program_id=int(pid) if pid else None)}
            return 200, {"kb": store.list(
                kind=kind, tag=tag,
                program_id=int(pid) if pid else None)}
        if method == "POST" and path == "/api/kb":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..intel.kb import KBStore
            b = body or {}
            entry = KBStore.for_program(
                self.db, int(b.get("program_id") or 0)).add(
                str(b.get("kind") or "note"), str(b.get("title") or ""),
                str(b.get("body") or ""), tags=b.get("tags") or [],
                program_id=b.get("program_id"),
                finding_id=b.get("finding_id"), asset_id=b.get("asset_id"),
                evidence_id=b.get("evidence_id"))
            return 201, {"kb": entry}
        if method == "GET" and path == "/api/automation":
            pid = _q("program_id")
            wid = _q("workflow_id")
            if wid:
                return 200, {"runs": self.db.list_auto_runs(int(wid))}
            return 200, {"workflows": self.db.list_auto_workflows(
                int(pid) if pid else None)}
        if method == "POST" and path == "/api/automation":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..ops.automation import AutomationEngine
            b = body or {}
            pid = int(b["program_id"])
            engine = AutomationEngine.for_program(self.db, pid)
            try:
                if b.get("workflow_id"):
                    out = engine.run(int(b["workflow_id"]),
                                     resume=bool(b.get("resume", True)))
                    return 201, {"run": out}
                wf = engine.create_workflow(
                    str(b.get("name") or "workflow"),
                    b.get("definition") or {"steps": b.get("steps") or []})
                out = engine.run(wf["id"], resume=False)
                return 201, {"workflow": wf, "run": out}
            except (ValueError, OSError) as exc:
                return 400, {"error": str(exc)}
        if method == "GET" and path == "/api/dashboard":
            pid = int(_q("program_id") or "1")
            name = (_q("page") or "overview")
            search = _q("q")
            try:
                limit = int(_q("limit") or "0") or None
            except ValueError:
                limit = None
            try:
                offset = int(_q("offset") or "0")
            except ValueError:
                offset = 0
            from ...reporting.dashboard import page as dash_page
            try:
                model = dash_page(self.db, pid, name, role,
                                  search=search, limit=limit, offset=offset)
            except PermissionError as exc:
                return 403, {"error": str(exc)}
            except KeyError as exc:
                return 404, {"error": str(exc)}
            return 200, model
        if method == "GET" and path == "/api/analytics":
            pid = int(_q("program_id") or "1")
            start = _q("start")
            end = _q("end")
            metric = _q("metric")
            fmt = _q("format")
            from ...reporting.analytics import AnalyticsEngine
            engine = AnalyticsEngine.for_program(self.db, pid)
            try:
                if fmt:
                    return 200, {"export": engine.export(pid, fmt, start, end)}
                if metric:
                    return 200, engine.trend(pid, metric, start, end)
                if (_q("aggregate") or "0") not in ("0", "", "false"):
                    engine.aggregate(pid)
                return 200, engine.summary(pid, start, end)
            except ValueError as exc:
                return 400, {"error": str(exc)}
        if method == "GET" and path == "/api/quality":
            pid = int(_q("program_id") or "1")
            from ...core.config import load_config
            from ..vuln.quality import SecurityQualityAudit
            cfg = load_config("scanner/config.yaml")
            return 200, SecurityQualityAudit.for_program(
                self.db, pid, cfg).run()
        if method == "POST" and path == "/api/quality/hold":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            b = body or {}
            hid = self.db.add_legal_hold(
                int(b["program_id"]), str(b.get("reason") or ""),
                b.get("asset_value"))
            return 201, {"hold_id": hid}
        if method == "GET" and path == "/api/quality/holds":
            raw_pid = _q("program_id")
            pid = int(raw_pid) if raw_pid else None
            return 200, {"holds": self.db.list_legal_holds(pid)}
        hold_match = re.match(r"^/api/quality/holds/(\d+)$", path)
        if hold_match and method == "DELETE":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            if not self.db.remove_legal_hold(
                    int(hold_match.group(1)),
                    released_by=getattr(user, "username", "api")):
                return 404, {"error": "legal hold not found"}
            return 200, {"released": True,
                         "hold_id": int(hold_match.group(1))}
        if method == "GET" and path == "/api/intelligence/records":
            pid = int(_q("program_id") or "0")
            kind = _q("kind")
            asset: Any = _q("asset")
            return 200, {"records": self.db.list_intel(pid, kind, asset)}
        if method == "GET" and path.startswith("/api/intelligence/assets/"):
            asset = path[len("/api/intelligence/assets/"):]
            pid = int(_q("program_id") or "0")
            return 200, {
                "records": self.db.list_intel(pid, asset_value=asset),
                "dns": self.db.list_dns(asset),
                "certs": self.db.list_certs(asset),
                "tech": self.db.list_tech(asset)}
        if method == "GET" and path == "/api/intelligence/graph":
            from ..intel.intelligence import IntelStore
            pid = int(_q("program_id") or "0")
            return 200, IntelStore.for_program(self.db, pid).graph()
        if method == "GET" and path == "/api/intelligence/changes":
            from ..intel.intelligence import IntelStore
            pid = int(_q("program_id") or "0")
            since = _q("since")
            return 200, {"changes": IntelStore.for_program(
                self.db, pid).changes(since)}
        if method == "GET" and path == "/api/intelligence/scores":
            pid = int(_q("program_id") or "0")
            return 200, {"scores": self.db.list_scores(pid)}
        if method == "GET" and path == "/api/intelligence/picture":
            from ..recon.attack_surface import AttackSurfaceEngine
            pid = int(_q("program_id") or "1")
            asset = _q("asset")
            return 200, AttackSurfaceEngine.for_program(
                self.db, pid).picture(pid, asset)
        if method in ("GET", "POST") and path == "/api/intelligence/deep-assessment":
            from ..vuln.deep_assessment import DeepAssessmentEngine
            pid = int(_q("program_id") or "1")
            if method == "POST" and not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            b = body or {}
            record = method == "POST" or (
                _q("record") or "0") in ("1", "true", "True")
            limit = int(_q("limit") or b.get("limit") or "2000")
            sink = (_q("sink") or b.get("sink"))
            source_trust = (_q("source_trust") or b.get("source_trust"))
            return 200, DeepAssessmentEngine.for_program(
                self.db, pid).summary(record=record, limit=limit,
                                      sink=sink, source_trust=source_trust)
        if method in ("GET", "POST") \
                and path == "/api/intelligence/source-assessment":
            from ..source_assessment import SourceAssessmentEngine
            pid = int(_q("program_id") or "1")
            if method == "POST" and not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            b = body or {}
            src_path = (_q("path") or b.get("path"))
            semgrep_config = (_q("semgrep_config") or b.get("semgrep_config"))
            record = method == "POST" or (
                _q("record") or "0") in ("1", "true", "True")
            src_cfg: dict = {}
            if semgrep_config:
                src_cfg["semgrep_config"] = semgrep_config
            try:
                return 200, SourceAssessmentEngine.for_program(
                    self.db, pid, src_cfg).summary(root=src_path,
                                                record=record)
            except ValueError as exc:
                return 400, {"error": str(exc)}
        if method == "GET" and path == "/api/workflows":
            pid = int(_q("program_id") or "0")
            root = (_q("root") or "")
            return 200, {"workflows": self.db.workflow_list(pid, root)}
        if method == "POST" and path == "/api/workflows/run":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ...core.config import load_config
            from ...core.scope import ProgramScope
            from ...verify.fingerprints import FingerprintDB
            from ...workflow.engine import run_modules
            b = body or {}
            cfg = load_config("scanner/config.yaml")
            results = run_modules(self.db, int(b["program_id"]), b["root"],
                                  b.get("modules") or ["recon"], cfg.model_dump(),
                                  ProgramScope.from_rules(
                                      self.db.list_scope_rules(int(b["program_id"]))),
                                  self.audit, None,
                                  FingerprintDB.from_config(cfg.model_dump()),
                                  force=bool(b.get("force")),
                                  checks=b.get("checks") or None)
            return 200, {"results": results}
        if method == "GET" and path == "/api/security/modules":
            from ...security.engine import SecurityEngine
            return 200, {"modules": SecurityEngine(self.db, 0, "").list_modules()}
        if method == "GET" and path == "/api/security/runs":
            pid = int(_q("program_id") or "0")
            root = (_q("root") or "")
            check = _q("check")
            return 200, {"runs": self.db.list_security_runs(pid, root, check)}
        if method == "GET" and path == "/api/security/evidence":
            run_id = int(_q("run_id") or "0")
            return 200, {"evidence": self.db.list_security_evidence(run_id or None)}
        if method == "GET" and path == "/api/security/findings":
            run_id = int(_q("run_id") or "0")
            return 200, {"findings": self.db.list_security_findings(run_id or None)}
        if method == "POST" and path == "/api/security/run":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ...security.engine import run_security_checks
            b = body or {}
            results = run_security_checks(
                self.db, int(b["program_id"]), b["root"],
                b.get("checks") or None, b.get("assets") or None,
                force=bool(b.get("force")))
            return 200, {"results": results}
        if method == "GET" and path == "/api/network/services":
            pid = int(_q("program_id") or "0")
            asset = _q("asset")
            return 200, {"services": self.db.list_network_services(pid, asset)}
        if method == "GET" and path == "/api/network/scans":
            pid = int(_q("program_id") or "0")
            asset = _q("asset")
            return 200, {"scans": self.db.list_port_scans(pid, asset)}
        if method == "GET" and path == "/api/network/exposures":
            pid = int(_q("program_id") or "0")
            asset = _q("asset")
            return 200, {"exposures": self.db.list_network_exposures(pid, asset)}
        if method == "GET" and path == "/api/network/banners":
            pid = int(_q("program_id") or "0")
            asset = _q("asset")
            return 200, {"banners": self.db.list_banner_evidence(pid, asset)}
        if method == "POST" and path == "/api/network/scan":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            import asyncio

            from ...core.scope import ScopeError
            from ..network.port_scanner import parse_port_spec
            from ..network.scanner import NetworkScanner
            b = body or {}
            net_cfg: dict = {}
            if b.get("timeout") is not None:
                net_cfg["network_timeout"] = float(b["timeout"])
            if b.get("concurrency") is not None:
                net_cfg["network_concurrency"] = int(b["concurrency"])
            if b.get("udp") is not None:
                net_cfg["udp_enabled"] = bool(b["udp"])
            if b.get("udp_ports"):
                net_cfg["network_udp_ports"] = list(b["udp_ports"])
            engine = NetworkScanner.for_program(
                self.db, int(b["program_id"]), net_cfg,
                authorized=True if b.get("authorize_ports") else None)
            kwargs: dict = {}
            if b.get("profile"):
                kwargs["profile"] = str(b["profile"])
            if b.get("ports"):
                ports = b["ports"]
                kwargs["ports"] = (parse_port_spec(ports)
                                   if isinstance(ports, str)
                                   else [int(p) for p in ports])
            if b.get("resume_ports"):
                resume = b["resume_ports"]
                kwargs["resume_ports"] = set(
                    parse_port_spec(resume) if isinstance(resume, str)
                    else [int(p) for p in resume])
            try:
                result: Any = asyncio.run(engine.collect(b["target"], **kwargs))
            except ScopeError:
                return 403, {"error": "scope or authorization refusal"}
            return 200, {"result": result}
        if method == "GET" and path in ("/api/contracts", "/api/contracts/health"):
            from ..contracts import ensure_builtins
            registry = ensure_builtins(self.db)
            if path.endswith("/health"):
                return 200, {"health": registry.health(self.db),
                             "count": len(registry.names())}
            return 200, {"contracts": registry.to_dict(self.db)}
        if method == "GET" and path.startswith("/api/contracts/"):
            from ..contracts import ensure_builtins
            name = path[len("/api/contracts/"):]
            contract = ensure_builtins(self.db).get(name)
            if contract is None:
                return 404, {"error": f"unknown module contract: {name}"}
            return 200, {"contract": contract.to_dict()}
        if method == "GET" and path == "/api/knowledge":
            from ..contracts import KnowledgeService
            pid = int(_q("program_id") or "0")
            kind = (_q("kind") or "asset")
            asset = _q("asset")
            limit = int(_q("limit") or "200")
            return 200, {"kind": kind,
                         "records": KnowledgeService(self.db).query(
                             pid, kind, asset, limit=limit)}
        if method == "POST" and path == "/api/knowledge":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..contracts import KnowledgeService
            b = body or {}
            result = KnowledgeService(self.db).contribute(
                int(b["program_id"]), str(b["kind"]), str(b["asset"]),
                str(b.get("source_module") or "api"),
                data=b.get("data") or {},
                confidence=int(b.get("confidence") or 50))
            return 200, {"result": result}
        if method == "GET" and path == "/api/email/infrastructure":
            pid = int(_q("program_id") or "0")
            domain = _q("domain")
            return 200, {"infrastructure": self.db.list_email_infrastructure(pid, domain)}
        if method == "GET" and path == "/api/email/findings":
            pid = int(_q("program_id") or "0")
            domain = _q("domain")
            return 200, {"findings": self.db.list_mail_security_findings(pid, domain)}
        if method == "GET" and path == "/api/email/metadata":
            pid = int(_q("program_id") or "0")
            domain = _q("domain")
            return 200, {"metadata": self.db.list_domain_metadata(pid, domain)}
        if method == "GET" and path == "/api/email/whois-history":
            pid = int(_q("program_id") or "0")
            domain = _q("domain")
            return 200, {"history": self.db.list_whois_history(pid, domain)}
        if method == "POST" and path == "/api/email/scan":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            import asyncio

            from ..recon.email_intel import EmailIntelligenceEngine
            b = body or {}
            engine = EmailIntelligenceEngine.for_program(self.db, int(b["program_id"]))
            result = asyncio.run(engine.collect(b["target"]))
            return 200, {"result": result}
        if method == "GET" and path == "/api/web/parameters":
            pid = int(_q("program_id") or "0")
            asset = _q("asset")
            ptype = _q("parameter_type")
            return 200, {"parameters": self.db.list_web_parameters(
                pid, asset, ptype)}
        if method == "GET" and path == "/api/web/robots":
            pid = int(_q("program_id") or "0")
            asset = _q("asset")
            return 200, {"robots": self.db.list_robots_entries(pid, asset)}
        if method == "GET" and path == "/api/web/sitemap":
            pid = int(_q("program_id") or "0")
            asset = _q("asset")
            return 200, {"sitemap": self.db.list_sitemap_urls(pid, asset)}
        if method == "GET" and path == "/api/web/favicons":
            pid = int(_q("program_id") or "0")
            asset = _q("asset")
            return 200, {"favicons": self.db.list_favicon_fingerprints(pid, asset)}
        if method == "GET" and path == "/api/web/technologies":
            pid = int(_q("program_id") or "0")
            asset = _q("asset")
            category = _q("category")
            return 200, {"technologies": self.db.list_technology_stacks(
                pid, asset, category)}
        if method == "POST" and path == "/api/web/scan":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            import asyncio

            from ..recon.web_content_intel import WebContentIntelligenceEngine
            b = body or {}
            engine = WebContentIntelligenceEngine.for_program(
                self.db, int(b["program_id"]))
            result = asyncio.run(engine.collect(b["target"]))
            return 200, {"result": result}
        if method == "GET" and path == "/api/crawl/jobs":
            pid = int(_q("program_id") or "0")
            return 200, {"jobs": self.db.list_crawl_jobs(pid)}
        if method == "GET" and path == "/api/crawl/urls":
            pid = int(_q("program_id") or "0")
            raw_job: Any = _q("job_id")
            job_id = int(raw_job) if raw_job else None
            return 200, {"urls": self.db.list_crawl_urls(pid, job_id)}
        if method == "GET" and path == "/api/crawl/graph":
            pid = int(_q("program_id") or "0")
            raw_job = _q("job_id")
            job_id = int(raw_job) if raw_job else None
            from ..crawl.engine import CrawlEngine
            engine = CrawlEngine.for_program(self.db, pid)
            return 200, engine.export_graph(job_id)
        if method == "GET" and path == "/api/crawl/params":
            pid = int(_q("program_id") or "0")
            raw_job = _q("job_id")
            job_id = int(raw_job) if raw_job else None
            return 200, {"params": self.db.list_crawl_params(pid, job_id)}
        if method == "GET" and path == "/api/crawl/forms":
            pid = int(_q("program_id") or "0")
            raw_job = _q("job_id")
            job_id = int(raw_job) if raw_job else None
            return 200, {"forms": self.db.list_crawl_forms(pid, job_id)}
        if method == "POST" and path == "/api/crawl/run":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            import asyncio

            from ..crawl.engine import CrawlEngine
            b = body or {}
            engine = CrawlEngine.for_program(self.db, int(b["program_id"]))
            result = asyncio.run(engine.crawl(
                b["seed"], auth_profile=b.get("auth_profile"),
                max_pages=b.get("max_pages"), max_depth=b.get("max_depth"),
                respect_robots=b.get("respect_robots"),
                render_js=b.get("render_js")))
            return 200, {"result": result}
        if method == "GET" and path == "/api/api/specs":
            pid = int(_q("program_id") or "0")
            return 200, {"specs": self.db.list_api_specs(pid)}
        if method == "GET" and path == "/api/api/endpoints":
            pid = int(_q("program_id") or "0")
            raw_spec = _q("spec_id")
            spec_id = int(raw_spec) if raw_spec else None
            rows = self.db.list_api_endpoints(pid)
            if spec_id is not None:
                rows = [r for r in rows if r.get("spec_id") == spec_id]
            return 200, {"endpoints": rows}
        if method == "GET" and path == "/api/api/tests":
            pid = int(_q("program_id") or "0")
            raw_endpoint = _q("endpoint_id")
            endpoint_id = int(raw_endpoint) if raw_endpoint else None
            kind = _q("kind")
            return 200, {"tests": self.db.list_api_tests(
                pid, endpoint_id=endpoint_id, kind=kind)}
        if method == "POST" and path == "/api/api/specs":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..vuln.api_testing import ApiTestingEngine
            b = body or {}
            engine = ApiTestingEngine.for_program(self.db, int(b["program_id"]))
            return 200, {"result": engine.import_spec(
                b["spec"], source=b.get("source"))}
        if method == "POST" and path == "/api/api/discover":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..vuln.api_testing import ApiTestingEngine
            b = body or {}
            engine = ApiTestingEngine.for_program(self.db, int(b["program_id"]))
            raw_job = b.get("job_id")
            return 200, {"result": engine.discover(
                job_id=int(raw_job) if raw_job else None,
                limit=int(b.get("limit", 500)))}
        if method == "POST" and path == "/api/api/test":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            import asyncio

            from ..vuln.api_testing import ApiTestingEngine
            b = body or {}
            engine = ApiTestingEngine.for_program(self.db, int(b["program_id"]))
            raw_ids = b.get("endpoint_ids") or []
            result = asyncio.run(engine.run_tests(
                str(b["kind"]), endpoint_ids=[int(i) for i in raw_ids] or None,
                limit=int(b.get("limit", 100)),
                authorized=bool(b.get("authorized", False)),
                identities=list(b.get("identities") or [])))
            return 200, {"result": result}
        if method == "GET" and path == "/api/access/profiles":
            pid = int(_q("program_id") or "0")
            return 200, {"profiles": self.db.list_auth_profiles(pid)}
        if method == "GET" and path == "/api/access/tests":
            pid = int(_q("program_id") or "0")
            raw_endpoint = _q("endpoint_id")
            endpoint_id = int(raw_endpoint) if raw_endpoint else None
            kind = _q("kind")
            return 200, {"tests": self.db.list_access_tests(
                pid, endpoint_id=endpoint_id, kind=kind)}
        if method == "GET" and path == "/api/access/map":
            pid = int(_q("program_id") or "0")
            return 200, {"map": self.db.list_permission_map(pid)}
        if method == "POST" and path == "/api/access/profiles":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..vuln.access_control import AccessTestingEngine
            b = body or {}
            engine = AccessTestingEngine.for_program(self.db, int(b["program_id"]))
            return 200, {"result": engine.add_profile(
                str(b["name"]), str(b.get("role", "user")),
                str(b.get("user_ref", "")), cookies=b.get("cookies"),
                storage_state=b.get("storage_state"),
                scopes=list(b.get("scopes") or []))}
        if method == "POST" and path == "/api/access/test":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            import asyncio

            from ..vuln.access_control import AccessTestingEngine
            b = body or {}
            engine = AccessTestingEngine.for_program(self.db, int(b["program_id"]))
            raw_ids = b.get("endpoint_ids") or []
            result = asyncio.run(engine.run_tests(
                str(b["kind"]), endpoint_ids=[int(i) for i in raw_ids] or None,
                limit=int(b.get("limit", 100)),
                authorized=bool(b.get("authorized", False)),
                profile_names=list(b.get("profiles") or [])))
            return 200, {"result": result}
        if method == "POST" and path == "/api/access/map":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..vuln.access_control import AccessTestingEngine
            b = body or {}
            engine = AccessTestingEngine.for_program(self.db, int(b["program_id"]))
            return 200, {"result": engine.rebuild_permission_map()}
        if method == "GET" and path == "/api/auth/flows":
            pid = int(_q("program_id") or "0")
            kind = _q("kind")
            return 200, {"flows": self.db.list_auth_flows(pid, kind=kind)}
        if method == "POST" and path == "/api/auth/analyze":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..vuln.auth_security import AuthSecurityEngine
            b = body or {}
            engine = AuthSecurityEngine.for_program(self.db, int(b["program_id"]))
            raw_flow = b.get("flow")
            if not raw_flow and b.get("flow_id"):
                result = engine.analyze_flow(int(b["flow_id"]))
            else:
                flow = raw_flow if isinstance(raw_flow, dict) else b
                captured = engine.capture_flow(
                    str(flow.get("kind") or "login"),
                    str(flow.get("url") or ""),
                    list(flow.get("steps") or []))
                result = engine.analyze_flow(int(captured["id"]))
            return 200, {"result": result}
        if method == "POST" and path == "/api/auth/jwt":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..vuln.auth_security import AuthSecurityEngine
            b = body or {}
            engine = AuthSecurityEngine.for_program(self.db, int(b["program_id"]))
            return 200, {"result": engine.analyze_jwt(
                str(b["token"]), secret=b.get("secret"))}
        if method == "GET" and path == "/api/vuln/candidates":
            pid = int(_q("program_id") or "0")
            vuln_class = _q("class")
            status = _q("status")
            return 200, {"candidates": self.db.list_vuln_candidates(
                pid, vuln_class=vuln_class, status=status)}
        if method == "POST" and path == "/api/vuln/scan":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ...core.scope import ScopeError
            from ..vuln.vuln_research import VulnResearchEngine
            b = body or {}
            engine = VulnResearchEngine.for_program(
                self.db, int(b["program_id"]), self.cfg)
            try:
                result = engine.scan(
                    str(b["class"]), str(b["location"]),
                    param=b.get("param"),
                    method=str(b.get("method") or "GET"),
                    body=b.get("body"), baseline=b.get("baseline"),
                    probes=b.get("probes"), marker=b.get("marker"))
            except (ValueError, ScopeError) as exc:
                return 400, {"error": str(exc)}
            return 200, {"result": result}
        if method == "GET" and path == "/api/browser/runs":
            pid = int(_q("program_id") or "0")
            return 200, {"runs": self.db.list_browser_runs(pid)}
        if method == "GET" and path == "/api/validate":
            pid = int(_q("program_id") or "0")
            status = _q("status")
            from ..vuln.validation import ValidationEngine
            engine = ValidationEngine.for_program(self.db, pid, self.cfg)
            return 200, engine.validate_run(status=status)
        if method == "POST" and path == "/api/validate":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ...core.scope import ScopeError
            from ..vuln.validation import ValidationEngine
            b = body or {}
            engine = ValidationEngine.for_program(
                self.db, int(b["program_id"]), self.cfg)
            try:
                result = engine.validate_candidate(int(b["candidate_id"]))
            except (ValueError, ScopeError) as exc:
                return 400, {"error": str(exc)}
            return 200, {"result": result}
        if method == "POST" and path == "/api/browser/run":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ...core.scope import ScopeError
            from ..ops.browser_automation import BrowserAutomationEngine
            b = body or {}
            engine = BrowserAutomationEngine.for_program(
                self.db, int(b["program_id"]))
            try:
                result = engine.run(
                    workflow_id=b.get("workflow_id"),
                    steps=b.get("steps"),
                    session_id=b.get("session_id"),
                    secrets=b.get("secrets"))
            except (ValueError, ScopeError) as exc:
                return 400, {"error": str(exc)}
            return 200, {"result": result}
        if method == "GET" and path == "/api/http/observations":
            pid = int(_q("program_id") or "0")
            raw_url = _q("url_id")
            url_id = int(raw_url) if raw_url else None
            kind = _q("kind")
            return 200, {"observations": self.db.list_http_observations(
                pid, url_id=url_id, kind=kind)}
        if method == "GET" and path == "/api/js/files":
            pid = int(_q("program_id") or "0")
            raw_file = _q("js_file_id")
            js_file_id = int(raw_file) if raw_file else None
            if js_file_id is not None:
                row = self.db.get_js_file(pid, js_file_id)
                return 200, {"files": [row] if row else []}
            return 200, {"files": self.db.list_js_files(pid)}
        if method == "GET" and path == "/api/js/secrets":
            pid = int(_q("program_id") or "0")
            raw_file = _q("js_file_id")
            js_file_id = int(raw_file) if raw_file else None
            kind = _q("kind")
            return 200, {"secrets": self.db.list_js_secrets(
                pid, js_file_id=js_file_id, kind=kind)}
        if method == "GET" and path == "/api/js/endpoints":
            pid = int(_q("program_id") or "0")
            raw_file = _q("js_file_id")
            js_file_id = int(raw_file) if raw_file else None
            return 200, {"endpoints": self.db.list_js_endpoints(
                pid, js_file_id=js_file_id)}
        if method == "POST" and path in ("/api/js/collect", "/api/js/analyze"):
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            import asyncio

            from ..intel.js_intel import JsAnalyzer
            b = body or {}
            engine = JsAnalyzer.for_program(self.db, int(b["program_id"]))
            if path.endswith("/collect"):
                result = asyncio.run(engine.collect_job(
                    int(b["job_id"]), limit=int(b.get("limit", 500))))
            else:
                raw_job = b.get("job_id")
                result = asyncio.run(engine.analyze(
                    job_id=int(raw_job) if raw_job else None,
                    limit=int(b.get("limit", 500))))
            return 200, {"result": result}
        if method == "GET" and path == "/api/crawler/jobs":
            pid = int(_q("program_id") or "0")
            return 200, {"jobs": self.db.list_crawl_jobs(pid)}
        if method == "GET" and path == "/api/crawler/urls":
            pid = int(_q("program_id") or "0")
            raw_job = _q("job_id")
            job_id = int(raw_job) if raw_job else None
            return 200, {"urls": self.db.list_crawl_urls(pid, job_id)}
        if method == "GET" and path == "/api/crawler/params":
            pid = int(_q("program_id") or "0")
            raw_job = _q("job_id")
            job_id = int(raw_job) if raw_job else None
            return 200, {"params": self.db.list_parameters(pid)}
        if method == "GET" and path == "/api/crawler/endpoints":
            pid = int(_q("program_id") or "0")
            return 200, {"endpoints": self.db.list_endpoints(pid)}
        if method == "GET" and path == "/api/crawler/js":
            pid = int(_q("program_id") or "0")
            return 200, {"javascript": self.db.list_js_files(pid)}
        if method == "GET" and path == "/api/crawler/technologies":
            pid = int(_q("program_id") or "0")
            return 200, {"technologies": self.db.list_tech_hits(pid)}
        if method == "GET" and path == "/api/crawler/stats":
            pid = int(_q("program_id") or "0")
            return 200, {"stats": self.db.crawler_stats(pid)}
        if method == "POST" and path in ("/api/crawler/run", "/api/crawler/resume"):
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            import asyncio

            from ..crawler.engine import CrawlerEngine
            b = body or {}
            engine = CrawlerEngine.for_program(self.db, int(b["program_id"]))
            if path.endswith("/resume"):
                result = asyncio.run(engine.resume(int(b["job_id"])))
            else:
                result = asyncio.run(engine.crawl(
                    b["seed"], auth_profile=b.get("auth_profile"),
                    max_pages=b.get("max_pages"), max_depth=b.get("max_depth"),
                    respect_robots=b.get("respect_robots"),
                    render_js=b.get("render_js")))
            return 200, {"result": result}
        if method == "GET" and path == "/api/recon/jobs":
            pid = int(_q("program_id") or "0")
            return 200, {"sources": self.db.list_recon_sources(pid)}
        if method == "GET" and path == "/api/recon/results":
            pid = int(_q("program_id") or "0")
            raw_source = _q("source_id")
            source_id = int(raw_source) if raw_source else None
            return 200, {"results": self.db.list_recon_results(pid, source_id),
                         "ips": self.db.list_ip_assets(pid),
                         "technologies": self.db.list_tech_hits(pid)}
        if method == "GET" and path == "/api/recon/export":
            pid = int(_q("program_id") or "0")
            root = (_q("root") or "")
            out_dir: Any = (_q("out_dir") or "")
            if not root or not out_dir:
                return 400, {"error": "root and out_dir required"}
            from ..engine_ecosystem.recon_pipeline import export_recon
            return 200, export_recon(self.db, pid, root, out_dir)
        if method == "POST" and path == "/api/recon/run":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..engine_ecosystem.recon_pipeline import run_recon_sync
            b = body or {}
            result = run_recon_sync(
                self.db, int(b["program_id"]), [b["root"]],
                b.get("mode", "passive"), self.cfg)
            return 200, {"result": result.to_dict(b["root"])}
        if method == "POST" and path == "/api/recon/import-nmap":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            from ..engine_ecosystem.recon_pipeline import import_nmap
            b = body or {}
            result = import_nmap(self.db, int(b["program_id"]), b["path"])
            return 200, {"result": result}
        if method == "GET" and path == "/api/assets":
            pid = int(_q("program_id") or "0")
            type_ = _q("type")
            status = _q("status")
            tag = _q("tag")
            raw_crit = _q("min_criticality")
            min_crit = int(raw_crit) if raw_crit else None
            return 200, {"assets": self.db.list_targets(
                pid, type_, status=status, tag=tag,
                min_criticality=min_crit)}
        if method == "GET" and path == "/api/assets/relations":
            pid = int(_q("program_id") or "0")
            value = _q("asset")
            return 200, {"relations": self.db.list_relations(
                pid, asset_value=value)}
        if method == "GET" and path == "/api/assets/history":
            pid = int(_q("program_id") or "0")
            value = _q("asset")
            return 200, {"history": self.db.list_asset_history(pid, value),
                         "timeline": self.db.list_timeline(pid, value)}
        match = re.match(r"^/api/assets/(\d+)/relations$", path)
        if match and method == "GET":
            pid = int(_q("program_id") or "0")
            asset = self.db.get_target_by_id(pid, int(match.group(1)))
            if not asset:
                return 404, {"error": "asset not found"}
            return 200, {"relations": self.db.list_relations(
                pid, asset_value=asset["value"])}
        match = re.match(r"^/api/assets/(\d+)/history$", path)
        if match and method == "GET":
            pid = int(_q("program_id") or "0")
            asset = self.db.get_target_by_id(pid, int(match.group(1)))
            if not asset:
                return 404, {"error": "asset not found"}
            return 200, {"history": self.db.list_asset_history(
                pid, asset["value"]), "timeline": self.db.list_timeline(
                pid, asset["value"])}
        match = re.match(r"^/api/assets/(\d+)/evidence$", path)
        if match and method == "GET":
            pid = int(_q("program_id") or "0")
            asset = self.db.get_target_by_id(pid, int(match.group(1)))
            out_dir = _q("out_dir")
            if not asset:
                return 404, {"error": "asset not found"}
            if not out_dir:
                return 400, {"error": "out_dir required"}
            from ..recon import AssetIntelligenceEngine
            engine = AssetIntelligenceEngine.for_program(self.db, pid)
            return 200, engine.evidence(asset["value"], out_dir)
        match = re.match(r"^/api/assets/(\d+)$", path)
        if match and method == "GET":
            pid = int(_q("program_id") or "0")
            asset = self.db.get_target_by_id(pid, int(match.group(1)))
            if not asset:
                return 404, {"error": "asset not found"}
            return 200, asset
        if method == "GET" and path == "/api/assets/export":
            pid = int(_q("program_id") or "0")
            from ..recon import AssetIntelligenceEngine
            engine = AssetIntelligenceEngine.for_program(self.db, pid)
            return 200, {"graph": engine.snapshot()}
        if method == "POST" and path == "/api/assets/enrich":
            if not self.auth.has_permission(role, "scan:run"):
                return 403, {"error": "forbidden"}
            import asyncio

            from ..recon import AssetIntelligenceEngine
            b = body or {}
            engine = AssetIntelligenceEngine.for_program(
                self.db, int(b["program_id"]))
            return 200, {"result": asyncio.run(engine.enrich(b["root"]))}
        if method == "POST" and path == "/api/webhook":
            return 200, {"received": True, "data": body}
        return 404, {"error": "not found"}


def create_app(db: Database, auth, audit=None,
               rate_limit: int = 120, rate_window: float = 60.0,
               telemetry=None, sso=None, cfg=None,
               resume_interrupted_workflows: bool | None = None) -> FastAPI:
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def _api_lifespan(_app):
        try:
            from ..infra.crash_recovery import (
                recover_interrupted_runs,
                resume_interrupted_workflows_enabled,
            )
            resume = resume_interrupted_workflows
            if resume is None:
                resume = resume_interrupted_workflows_enabled()
            recover_interrupted_runs(
                db, resume_interrupted=bool(resume))
        except Exception:
            pass
        yield

    app = FastAPI(title="Subdomain Takeover Scanner API", version=VERSION,
                  description="Professional subdomain takeover platform API",
                  lifespan=_api_lifespan)

    cfg = cfg.model_dump() if hasattr(cfg, "model_dump") else cfg
    api = API(db, auth, audit, RateLimiter(rate_limit, rate_window), cfg=cfg)

    @app.middleware("http")
    async def _security_headers(request, call_next):
        import uuid
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Strict-Transport-Security"] = \
            "max-age=31536000; includeSubDomains"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Permissions-Policy"] = \
            "geolocation=(), microphone=(), camera=(), payment=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Request-ID"] = request_id
        return response

    @app.exception_handler(HTTPException)
    async def _http_exc(request, exc: HTTPException):
        return JSONResponse(status_code=exc.status_code,
                            content={"ok": False,
                                     "error": {"code": exc.status_code,
                                               "detail": exc.detail}})

    @app.exception_handler(Exception)
    async def _unhandled(request, exc: Exception):
        if audit is not None:
            audit.write("api_error", path=str(request.url.path), error=str(exc))
        return JSONResponse(status_code=500,
                            content={"ok": False,
                                     "error": {"code": 500,
                                               "detail": "internal error"}})

    async def require_key(request: Request,
                           x_api_key: str = Header(default="")):
        user = auth.authenticate_key(x_api_key) if x_api_key else None
        if not user:
            raise HTTPException(status_code=401, detail="unauthorized")
        if not api.limiter.allow(x_api_key):
            raise HTTPException(status_code=429, detail="rate limit exceeded")
        pid = API._program_id(request.method, request.url.path,
                              dict(request.query_params), None)
        if pid is None and request.method in ("POST", "PUT", "PATCH", "DELETE"):
            try:
                raw = await request.body()
                if raw:
                    import json as _json
                    payload = _json.loads(raw)
                    pid = API._program_id(request.method, request.url.path,
                                          dict(request.query_params), payload)
            except Exception:
                pid = None
        if pid is not None:
            role = getattr(user, "role", "viewer")
            permission = ("scan:run"
                          if request.method in ("POST", "PUT", "PATCH", "DELETE")
                          else None)
            if request.url.path.endswith("/members") and request.method == "POST":
                permission = "program:invite"
            try:
                db.ensure_program_access(pid, user.id, permission, role)
                if permission and not re.match(r"^/api/programs/\d+$",
                                               request.url.path):
                    db.ensure_program_active(pid)
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except ProgramStatusError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except Exception as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
        return user

    def require_perm(permission: str):
        async def _dep(user=Depends(require_key)):
            role = getattr(user, "role", "viewer")
            if not auth.has_permission(role, permission):
                raise HTTPException(status_code=403, detail=f"requires {permission}")
            return user
        return _dep

    @app.get("/version")
    def version():
        return {"name": "subdomain-takeover-scanner", "version": app.version,
                "api_versions": ["v1"]}

    @app.get("/health")
    def health():
        hc = db.health_check()
        return {"status": "ok" if hc["healthy"] else "degraded", "database": hc}

    @app.get("/metrics")
    def metrics():
        from fastapi.responses import PlainTextResponse
        parts = []
        if telemetry is not None:
            parts.append(telemetry.metrics_text())
        try:
            from ..ops.prometheus_exporter import render_db_metrics
            parts.append(render_db_metrics(db))
        except Exception:
            pass
        text = "".join(parts) or "# telemetry not configured\n"
        return PlainTextResponse(text,
                                 media_type="text/plain; version=0.0.4")

    @app.get("/sso/providers")
    @app.get("/api/sso/providers")
    def sso_providers():
        if sso is None:
            return {"providers": []}
        return {"providers": db.list_sso_configs()}

    @app.post("/login")
    def login(body: LoginRequest):
        token = auth.login(body.username, body.password)
        if audit is not None:
            audit.write("login", username=body.username,
                        ok=token is not None)
        if not token:
            raise HTTPException(status_code=401, detail="invalid credentials")
        return {"token": token, "token_type": "bearer"}

    @app.get("/stats")
    def stats(user=Depends(require_key)):
        return db.stats()

    @app.get("/severity")
    def severity(user=Depends(require_key)):
        return db.severity_distribution()

    @app.get("/providers")
    def providers(user=Depends(require_key)):
        return db.provider_distribution()

    @app.get("/domains")
    def domains(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                user=Depends(require_key)):
        return {"domains": db.list_domains(limit=limit, offset=offset)}

    @app.get("/programs")
    @app.get("/api/programs")
    def programs(status: str | None = Query(default=None), user=Depends(require_key)):
        if getattr(user, "role", "viewer") == "admin":
            rows = db.list_programs(status)
        else:
            rows = db.list_programs_for_user(user.id,
                                             getattr(user, "role", "viewer"),
                                             status)
        return {"programs": rows}

    @app.post("/programs", status_code=201)
    @app.post("/api/programs", status_code=201)
    def program_create(body: ProgramIn, user=Depends(require_perm("scan:run"))):
        try:
            pid = db.create_program(body.name, body.platform, body.url, body.notes,
                                    actor=getattr(user, "username", "api"),
                                    creator_user_id=user.id)
        except Exception as exc:
            # A duplicate program name violates the UNIQUE constraint on
            # programs.name. Return a clear 409 instead of an opaque 500
            # "internal error" so the GUI can show a meaningful message.
            if "UNIQUE constraint failed" in str(exc) or exc.__class__.__name__ == "IntegrityError":
                raise HTTPException(
                    status_code=409,
                    detail=f"a program named '{body.name}' already exists",
                ) from exc
            raise
        return db.get_program(pid)

    @app.get("/programs/{program_id}")
    @app.get("/api/programs/{program_id}")
    def program_detail(program_id: int, user=Depends(require_key)):
        p = db.get_program(program_id)
        if not p:
            raise HTTPException(status_code=404, detail="program not found")
        p["scope"] = db.list_scope_rules(program_id)
        return p

    @app.patch("/programs/{program_id}")
    def program_update(program_id: int, body: ProgramUpdateIn,
                       user=Depends(require_perm("scan:run"))):
        p = db.update_program(program_id, **body.model_dump(exclude_none=True))
        if not p:
            raise HTTPException(status_code=404, detail="program not found")
        return p

    @app.delete("/programs/{program_id}")
    def program_delete(program_id: int, user=Depends(require_perm("scan:run"))):
        if getattr(user, "role", "viewer") != "admin":
            raise HTTPException(status_code=403,
                                detail="admin role required to delete a program")
        if not db.delete_program(program_id,
                                 actor=getattr(user, "username", "api")):
            raise HTTPException(status_code=404, detail="program not found")
        return {"deleted": True, "id": program_id}

    @app.get("/programs/{program_id}/export")
    def program_export(program_id: int, user=Depends(require_key)):
        data = db.export_program(program_id)
        if not data:
            raise HTTPException(status_code=404, detail="program not found")
        db.add_history(program_id, "program_exported",
                       getattr(user, "username", "api"), {})
        return db.export_program(program_id)

    @app.post("/programs/{program_id}/scope", status_code=201)
    def program_scope_add(program_id: int, body: ScopeRuleIn,
                          user=Depends(require_perm("scan:run"))):
        if not db.get_program(program_id):
            raise HTTPException(status_code=404, detail="program not found")
        rid = db.add_scope_rule(program_id, body.kind, body.target_type,
                                body.value, body.source,
                                actor=getattr(user, "username", "api"))
        return {"id": rid}

    @app.get("/programs/{program_id}/scope")
    def program_scope_list(program_id: int, user=Depends(require_key)):
        return {"rules": db.list_scope_rules(program_id)}

    @app.delete("/programs/{program_id}/scope/{rule_id}")
    def program_scope_remove(program_id: int, rule_id: int,
                             user=Depends(require_perm("scan:run"))):
        ok = db.remove_scope_rule(program_id, rule_id,
                                  actor=getattr(user, "username", "api"))
        if not ok:
            raise HTTPException(status_code=404, detail="scope rule not found")
        return {"removed": True}

    @app.post("/programs/{program_id}/notes", status_code=201)
    def program_note_add(program_id: int, body: NoteIn,
                         user=Depends(require_perm("scan:run"))):
        nid = db.add_note(program_id, body.body, body.tags, body.asset_id,
                          actor=getattr(user, "username", "api"))
        return {"id": nid}

    @app.get("/programs/{program_id}/notes")
    def program_notes(program_id: int, user=Depends(require_key)):
        return {"notes": db.list_notes(program_id)}

    @app.get("/programs/{program_id}/history")
    def program_history(program_id: int, user=Depends(require_key)):
        return {"history": db.list_history(program_id)}

    @app.post("/programs/{program_id}/members", status_code=201)
    def program_member_add(program_id: int, body: MemberIn,
                           user=Depends(require_key)):
        mid = db.add_program_member(program_id, body.user_id, body.role)
        db.add_history(program_id, "member_added",
                       getattr(user, "username", "api"),
                       {"user_id": body.user_id, "role": body.role})
        return {"id": mid}

    @app.get("/programs/{program_id}/members")
    def program_members_list(program_id: int, user=Depends(require_key)):
        return {"members": db.list_program_members(program_id)}

    # ---- auth profile endpoints ----
    @app.get("/auth/profiles")
    def auth_profiles_list(program_id: int = Query(...), user=Depends(require_key)):
        return {"profiles": db.list_robust_auth_profiles(program_id)}

    @app.get("/auth/profiles/{profile_id}")
    def auth_profile_get(program_id: int, profile_id: int, user=Depends(require_key)):
        profile = db.get_robust_auth_profile(program_id, profile_id)
        if not profile:
            raise HTTPException(status_code=404, detail="Profile not found")
        return profile

    @app.post("/auth/profiles", status_code=201)
    def auth_profile_create(program_id: int, body: AuthProfileIn,
                            user=Depends(require_perm("scan:run"))):
        creds = body.credentials or {}
        headers = body.refresh_headers or creds.get("headers") or {}
        cookies = creds.get("cookies") or {}
        profile_id = db.add_robust_auth_profile(
            program_id=program_id,
            name=body.name,
            auth_type=body.auth_type,
            username=str(creds.get("username") or ""),
            password=str(creds.get("password") or ""),
            headers=headers if isinstance(headers, dict) else {},
            cookies=cookies if isinstance(cookies, dict) else {},
            token_selector=str(creds.get("token_selector") or creds.get("token") or ""),
            refresh_url=body.refresh_url or "",
            refresh_method=body.refresh_method or "POST",
            refresh_body=body.refresh_body or {},
        )
        return {"id": profile_id}

    @app.patch("/auth/profiles/{profile_id}")
    def auth_profile_update(program_id: int, profile_id: int, body: AuthProfileUpdate,
                            user=Depends(require_perm("scan:run"))):
        import json as _json

        from ...core.db import ScanAuthProfile as _SAP
        updates = body.model_dump(exclude_unset=True)
        creds = updates.get("credentials") or {}
        with db.session() as s:
            row = s.query(_SAP).filter(
                _SAP.program_id == program_id, _SAP.id == profile_id).first()
            if row is None:
                raise HTTPException(status_code=404, detail="Profile not found")
            if updates.get("name"):
                row.name = updates["name"]
            if "username" in creds:
                row.username = str(creds.get("username") or "")
            if "password" in creds:
                row.password = str(creds.get("password") or "")
            if isinstance(creds.get("cookies"), dict):
                row.cookies = _json.dumps(creds["cookies"])
            if isinstance(creds.get("headers"), dict):
                merged = _json.loads(row.headers or "{}")
                merged.update(creds["headers"])
                row.headers = _json.dumps(merged)
            if creds.get("token_selector") or creds.get("token"):
                row.token_selector = str(creds.get("token_selector") or creds.get("token"))
            if updates.get("refresh_headers"):
                merged = _json.loads(row.headers or "{}")
                merged.update(updates["refresh_headers"])
                row.headers = _json.dumps(merged)
            for field in ("refresh_url", "refresh_method"):
                if updates.get(field):
                    setattr(row, field, updates[field])
            if updates.get("refresh_body") is not None:
                row.refresh_body = _json.dumps(updates["refresh_body"] or {})
            s.commit()
        return {"updated": True}

    @app.delete("/auth/profiles/{profile_id}")
    def auth_profile_delete(program_id: int, profile_id: int,
                            user=Depends(require_perm("scan:run"))):
        ok = db.delete_robust_auth_profile(program_id, profile_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Profile not found")
        return {"deleted": True}

    @app.post("/auth/test-login")
    async def auth_test_login(program_id: int = Query(...),
                              profile_id: int = Query(...),
                              url: str = Query(...),
                              user=Depends(require_perm("scan:run"))):
        from ...platform.auth.session_manager import create_session_manager
        session_mgr = create_session_manager(db, program_id)
        ok = await session_mgr.login(profile_id, url or None)
        return {"ok": ok, "profile_id": profile_id, "url": url}

    @app.get("/auth/sessions")
    def auth_sessions_list(program_id: int = Query(...), user=Depends(require_key)):
        sessions = []
        for profile in db.list_robust_auth_profiles(program_id):
            state = db.get_session_state(int(profile["id"])) or {}
            sessions.append({
                "id": state.get("id"),
                "profile_id": profile["id"],
                "profile_name": profile.get("name"),
                "is_valid": bool(state.get("is_valid")),
                "expires_at": state.get("expires_at"),
                "last_used": state.get("last_used"),
                "cookie_count": len(state.get("cookies") or {}),
                "header_count": len(state.get("headers") or {}),
                "token_count": len(state.get("tokens") or {}),
            })
        return {"sessions": sessions}

    @app.post("/auth/sessions/{session_id}/refresh")
    async def auth_session_refresh(program_id: int, session_id: int,
                                   user=Depends(require_perm("scan:run"))):
        from ...platform.auth.session_manager import create_session_manager
        session_mgr = create_session_manager(db, program_id)
        result = await session_mgr.refresh_session(session_id)
        return result

    @app.post("/auth/sessions/{session_id}/verify")
    async def auth_session_verify(program_id: int, session_id: int,
                                  user=Depends(require_perm("scan:run"))):
        from ...platform.auth.session_manager import create_session_manager
        session_mgr = create_session_manager(db, program_id)
        result = await session_mgr.verify_session(session_id)
        return result

    # ---- intelligence endpoints ----
    @app.get("/intelligence/records")
    def intelligence_records(program_id: int = Query(...),
                             kind: str | None = Query(default=None),
                             asset: str | None = Query(default=None),
                             user=Depends(require_key)):
        return {"records": db.list_intel(program_id, kind, asset)}

    @app.get("/intelligence/assets/{asset}")
    def intelligence_asset(asset: str, program_id: int = Query(...),
                           user=Depends(require_key)):
        return {
            "records": db.list_intel(program_id, asset_value=asset),
            "dns": db.list_dns(asset),
            "certs": db.list_certs(asset),
            "tech": db.list_tech(asset),
        }

    @app.get("/intelligence/graph")
    def intelligence_graph(program_id: int = Query(...), user=Depends(require_key)):
        from ..intel.intelligence import IntelStore
        return IntelStore.for_program(db, program_id).graph()

    @app.get("/intelligence/changes")
    def intelligence_changes(program_id: int = Query(...),
                             since: str | None = Query(default=None),
                             user=Depends(require_key)):
        from ..intel.intelligence import IntelStore
        return {"changes": IntelStore.for_program(db, program_id).changes(since)}

    @app.get("/intelligence/scores")
    def intelligence_scores(program_id: int = Query(...), user=Depends(require_key)):
        return {"scores": db.list_scores(program_id)}

    @app.get("/intelligence/report")
    def intelligence_report(program_id: int = Query(...), user=Depends(require_key)):
        from ..intel.intelligence import IntelStore
        return IntelStore.for_program(db, program_id).report()

    @app.get("/intelligence/targets")
    def intelligence_targets(program_id: int = Query(...),
                             type: str | None = Query(default=None),
                             user=Depends(require_key)):
        return {"targets": db.list_targets(program_id, type)}

    @app.get("/intelligence/applications")
    def intelligence_applications(program_id: int = Query(...),
                                  user=Depends(require_key)):
        return {"applications": db.list_applications(program_id)}

    # New Intelligence Engine endpoints
    @app.get("/intelligence/graph/detailed")
    def intelligence_graph_detailed(program_id: int = Query(...),
                                     asset_type: str | None = Query(default=None),
                                     asset_value: str | None = Query(default=None),
                                     depth: int = Query(default=2),
                                     user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return engine.graph.get_graph(
            asset_type=asset_type,
            asset_value=asset_value,
            depth=depth
        )

    @app.get("/intelligence/score/assets")
    def intelligence_score_assets(program_id: int = Query(...),
                                   asset_type: str | None = Query(default=None),
                                   min_score: float = Query(default=0.0),
                                   user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        scores = engine.scorer.score_all_assets()
        if asset_type:
            scores = [s for s in scores if s.get("asset_type") == asset_type]
        if min_score > 0:
            scores = [s for s in scores if s.get("total", 0) >= min_score]
        return {"scores": scores}

    @app.post("/intelligence/snapshot")
    def intelligence_create_snapshot(program_id: int = Query(...),
                                      label: str = Query(...),
                                      description: str = Query(default=""),
                                      user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        snapshot_id = engine.change_detector.create_snapshot(
            label, description=description)
        return {"snapshot_id": snapshot_id}

    @app.get("/intelligence/snapshots")
    def intelligence_list_snapshots(program_id: int = Query(...),
                                     user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return {"snapshots": engine.change_detector.list_snapshots()}

    @app.get("/intelligence/snapshots/{snapshot_id}/diff")
    def intelligence_snapshot_diff(program_id: int = Query(...),
                                    snapshot_id: int = Path(...),
                                    user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        diff = engine.change_detector.get_changes(snapshot_id)
        return {"diff": diff}

    @app.get("/intelligence/correlations")
    def intelligence_correlations(program_id: int = Query(...),
                                   group_id: str | None = Query(default=None),
                                   user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        if group_id:
            group = next((g for g in engine.correlator.get_correlation_groups()
                          if g.get("group") == group_id), None)
            return {"group": group}
        return {"groups": engine.correlator.get_correlation_groups()}

    @app.post("/intelligence/correlate")
    def intelligence_correlate(program_id: int = Query(...),
                                finding_id: int = Query(...),
                                user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        group = engine.correlator.correlate_finding(finding_id, {})
        return {"group": group}

    @app.get("/intelligence/evidence")
    def intelligence_evidence(program_id: int = Query(...),
                               asset_id: int | None = Query(default=None),
                               finding_id: int | None = Query(default=None),
                               user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        evidence = engine.evidence.search_evidence(
            asset_id=asset_id, finding_id=finding_id)
        return {"evidence": evidence}

    @app.post("/intelligence/evidence")
    def intelligence_add_evidence(program_id: int = Query(...),
                                   asset_id: int = Query(...),
                                   source_module: str = Query(...),
                                   evidence_type: str = Query(...),
                                   content: str = Query(...),
                                   title: str = Query(default=""),
                                   user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        evidence_id = engine.evidence.add_evidence(
            asset_id=asset_id, source_module=source_module,
            evidence_type=evidence_type, content=content, title=title,
        )
        return {"evidence_id": evidence_id}

    @app.post("/intelligence/evidence/link")
    def intelligence_link_evidence(program_id: int = Query(...),
                                    evidence_id: int = Query(...),
                                    finding_id: int = Query(...),
                                    user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        engine.evidence.link_evidence_to_finding(evidence_id, finding_id)
        return {"ok": True}

    @app.get("/intelligence/reasoning")
    def intelligence_reasoning(program_id: int = Query(...),
                                finding_id: int | None = Query(default=None),
                                user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        records = engine.reasoning.get_reasoning(finding_id=finding_id)
        return {"reasoning": records}

    @app.post("/intelligence/reasoning")
    def intelligence_add_reasoning(program_id: int = Query(...),
                                    finding_id: int = Query(...),
                                    reasoning_type: str = Query(...),
                                    hypothesis: str = Query(...),
                                    evidence_ids: list[int] = Query(default=[]),
                                    confidence: int = Query(default=50),
                                    user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        record_id = engine.reasoning.add_reasoning(
            finding_id=finding_id, reasoning_type=reasoning_type,
            hypothesis=hypothesis, evidence_ids=evidence_ids, confidence=confidence
        )
        return {"record_id": record_id}

    @app.get("/intelligence/notes")
    def intelligence_notes(program_id: int = Query(...),
                            finding_id: int | None = Query(default=None),
                            tag: str | None = Query(default=None),
                            user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        notes = engine.research.search_notes(
            finding_id=finding_id, tags=[tag] if tag else None)
        return {"notes": notes}

    @app.post("/intelligence/notes")
    def intelligence_add_note(program_id: int = Query(...),
                               title: str = Query(...),
                               content: str = Query(...),
                               finding_id: int | None = Query(default=None),
                               tags: list[str] = Query(default=[]),
                               user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        note_id = engine.research.add_note(
            "note", title=title, body=content, finding_id=finding_id, tags=tags
        )
        return {"note_id": note_id}

    @app.patch("/intelligence/notes/{note_id}")
    def intelligence_update_note(program_id: int = Query(...),
                                  note_id: int = Path(...),
                                  content: str = Query(...),
                                  tags: list[str] = Query(default=[]),
                                  user=Depends(require_perm("scan:run"))):
        import json as _json

        from ...core.db import IntelResearchNote as _IRN
        with db.session() as s:
            note = s.query(_IRN).filter(
                _IRN.program_id == program_id, _IRN.id == note_id).first()
            if note is None:
                raise HTTPException(status_code=404, detail="Note not found")
            note.body = content
            if tags:
                note.tags = _json.dumps(tags)
            s.commit()
        return {"ok": True}

    @app.get("/intelligence/events")
    def intelligence_events(program_id: int = Query(...),
                             event_type: str | None = Query(default=None),
                             limit: int = Query(default=100),
                             user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        events = engine.events.get_events(event_type=event_type, limit=limit)
        return {"events": events}

    @app.get("/intelligence/events/unprocessed")
    def intelligence_unprocessed_events(program_id: int = Query(...),
                                         limit: int = Query(default=100),
                                         user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        events = engine.events.get_unprocessed_events(limit)
        return {"events": events}

    @app.post("/intelligence/events/{event_id}/process")
    def intelligence_process_event(program_id: int = Query(...),
                                    event_id: int = Path(...),
                                    user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        engine.events.mark_processed(event_id)
        return {"ok": True}

    @app.get("/intelligence/pipelines")
    def intelligence_pipelines(program_id: int = Query(...),
                                user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return {"pipelines": engine.pipeline.list_pipelines()}

    @app.post("/intelligence/pipelines")
    def intelligence_create_pipeline(program_id: int = Query(...),
                                      name: str = Query(...),
                                      stages: list[str] = Query(...),
                                      user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        pipeline_id = engine.pipeline.create_pipeline(name, stages)
        return {"pipeline_id": pipeline_id}

    @app.post("/intelligence/pipelines/{pipeline_id}/run")
    def intelligence_run_pipeline(program_id: int = Query(...),
                                   pipeline_id: int = Path(...),
                                   user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        engine.pipeline.start_pipeline(pipeline_id)
        return {"ok": True}

    @app.post("/intelligence/pipelines/{pipeline_id}/pause")
    def intelligence_pause_pipeline(program_id: int = Query(...),
                                     pipeline_id: int = Path(...),
                                     user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        engine.pipeline.pause_pipeline(pipeline_id)
        return {"ok": True}

    @app.post("/intelligence/pipelines/{pipeline_id}/resume")
    def intelligence_resume_pipeline(program_id: int = Query(...),
                                      pipeline_id: int = Path(...),
                                      user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        engine.pipeline.resume_pipeline(pipeline_id)
        return {"ok": True}

    @app.get("/intelligence/summary")
    def intelligence_summary(program_id: int = Query(...),
                              user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return engine.get_intelligence_summary()

    @app.get("/intelligence/export")
    def intelligence_export(program_id: int = Query(...),
                             format: str = Query(default="json"),
                             user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return engine.graph.export(format)

    @app.get("/intelligence/hypotheses")
    def intelligence_hypotheses(program_id: int = Query(...),
                                 user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return engine.reasoning.generate_hypotheses_from_context()

    @app.get("/intelligence/deep-assessment")
    def intelligence_deep_assessment(program_id: int = Query(...),
                                     record: bool = Query(default=False),
                                     limit: int = Query(default=2000),
                                     sink: str | None = Query(default=None),
                                     source_trust: str | None = Query(default=None),
                                     user=Depends(require_key)):
        from ..vuln.deep_assessment import DeepAssessmentEngine
        return DeepAssessmentEngine.for_program(db, program_id).summary(
            record=record, limit=limit, sink=sink, source_trust=source_trust)

    @app.post("/intelligence/deep-assessment")
    def intelligence_run_deep_assessment(program_id: int = Query(...),
                                         limit: int = Query(default=2000),
                                         sink: str | None = Query(default=None),
                                         source_trust: str | None = Query(default=None),
                                         user=Depends(require_perm("scan:run"))):
        from ..vuln.deep_assessment import DeepAssessmentEngine
        return DeepAssessmentEngine.for_program(db, program_id).summary(
            record=True, limit=limit, sink=sink, source_trust=source_trust)

    @app.get("/intelligence/source-assessment")
    def intelligence_source_assessment(
            program_id: int = Query(...),
            path: str | None = Query(default=None),
            record: bool = Query(default=False),
            semgrep_config: str | None = Query(default=None),
            user=Depends(require_key)):
        from ..source_assessment import SourceAssessmentEngine
        cfg: dict = {}
        if semgrep_config:
            cfg["semgrep_config"] = semgrep_config
        try:
            return SourceAssessmentEngine.for_program(
                db, program_id, cfg).summary(root=path, record=record)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/intelligence/source-assessment")
    def intelligence_run_source_assessment(
            program_id: int = Query(...),
            path: str | None = Query(default=None),
            semgrep_config: str | None = Query(default=None),
            user=Depends(require_perm("scan:run"))):
        from ..source_assessment import SourceAssessmentEngine
        cfg: dict = {}
        if semgrep_config:
            cfg["semgrep_config"] = semgrep_config
        try:
            return SourceAssessmentEngine.for_program(
                db, program_id, cfg).summary(root=path, record=True)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/intelligence/priorities")
    def intelligence_priorities(program_id: int = Query(...),
                                 limit: int = Query(default=20),
                                 user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return {"priorities": engine.reasoning.prioritize_investigations(limit)}

    @app.get("/intelligence/understand")
    def intelligence_understand(program_id: int = Query(...),
                                 user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return engine.reasoning.build_application_understanding()

    @app.post("/intelligence/ask")
    def intelligence_ask(program_id: int = Query(...),
                          question: str = Query(...),
                          user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return engine.reasoning.answer_research_question(question)

    @app.get("/intelligence/correlations/contextual")
    def intelligence_contextual_correlations(program_id: int = Query(...),
                                              user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return engine.correlation.build_contextual_correlations()

    @app.get("/intelligence/memory/compare")
    def intelligence_memory_compare(program_id: int = Query(...),
                                     current_snapshot_id: int = Query(default=0),
                                     previous_snapshot_id: int | None = Query(default=None),
                                     user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return engine.memory.compare_with_previous(current_snapshot_id or 0, previous_snapshot_id)

    @app.get("/intelligence/memory/compare-programs")
    def intelligence_compare_programs(program_id: int = Query(...),
                                       other_program_id: int = Query(...),
                                       user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return engine.memory.compare_programs(other_program_id)

    @app.get("/intelligence/report")
    def intelligence_full_report(program_id: int = Query(...),
                                  user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        return engine.report.generate_full_report()

    @app.get("/intelligence/entities")
    def intelligence_entities(program_id: int = Query(...),
                               entity_type: str | None = Query(default=None),
                               user=Depends(require_key)):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        entities = engine.resolver.get_entities(entity_type=entity_type)
        return {"entities": entities}

    @app.post("/intelligence/entities/resolve")
    def intelligence_resolve_entities(program_id: int = Query(...),
                                       user=Depends(require_perm("scan:run"))):
        from ..intel.intelligence_engine import IntelligenceEngine
        engine = IntelligenceEngine(db, program_id)
        result = engine.resolver.resolve_all()
        return {"result": result}

    @app.get("/network/services")
    def network_services(program_id: int = Query(...),
                         asset: str | None = Query(default=None),
                         user=Depends(require_key)):
        return {"services": db.list_network_services(program_id, asset)}

    @app.get("/network/scans")
    def network_scans(program_id: int = Query(...),
                      asset: str | None = Query(default=None),
                      user=Depends(require_key)):
        return {"scans": db.list_port_scans(program_id, asset)}

    @app.get("/network/exposures")
    def network_exposures(program_id: int = Query(...),
                          asset: str | None = Query(default=None),
                          user=Depends(require_key)):
        return {"exposures": db.list_network_exposures(program_id, asset)}

    @app.get("/network/banners")
    def network_banners(program_id: int = Query(...),
                        asset: str | None = Query(default=None),
                        user=Depends(require_key)):
        return {"banners": db.list_banner_evidence(program_id, asset)}

    @app.get("/contracts")
    def list_contracts(category: str | None = Query(default=None),
                       user=Depends(require_key)):
        from ..contracts import ensure_builtins
        registry = ensure_builtins(db)
        rows: list[dict] = registry.to_dict(db)
        if category:
            rows = [r for r in rows if r["category"] == category]
        return {"contracts": rows}

    @app.get("/contracts/health")
    def contracts_health(user=Depends(require_key)):
        from ..contracts import ensure_builtins
        registry = ensure_builtins(db)
        return {"health": registry.health(db),
                "count": len(registry.names())}

    @app.get("/contracts/{name}")
    def get_contract(name: str, user=Depends(require_key)):
        from ..contracts import ensure_builtins
        contract = ensure_builtins(db).get(name)
        if contract is None:
            raise HTTPException(status_code=404,
                                detail=f"unknown module contract: {name}")
        return {"contract": contract.to_dict()}

    @app.get("/knowledge")
    def knowledge_query(program_id: int = Query(...),
                        kind: str = Query(default="asset"),
                        asset: str | None = Query(default=None),
                        limit: int = Query(default=200),
                        user=Depends(require_key)):
        from ..contracts import KnowledgeService
        return {"kind": kind,
                "records": KnowledgeService(db).query(
                    program_id, kind, asset, limit=limit)}

    @app.post("/knowledge")
    def knowledge_contribute(payload: dict,
                             user=Depends(require_perm("scan:run"))):
        from ..contracts import KnowledgeService
        result = KnowledgeService(db).contribute(
            int(payload["program_id"]), str(payload["kind"]),
            str(payload["asset"]),
            str(payload.get("source_module") or "api"),
            data=payload.get("data") or {},
            confidence=int(payload.get("confidence") or 50))
        return {"result": result}

    @app.get("/email/infrastructure")
    def email_infrastructure(program_id: int = Query(...),
                             domain: str | None = Query(default=None),
                             user=Depends(require_key)):
        return {"infrastructure": db.list_email_infrastructure(program_id, domain)}

    @app.get("/email/findings")
    def email_findings(program_id: int = Query(...),
                       domain: str | None = Query(default=None),
                       user=Depends(require_key)):
        return {"findings": db.list_mail_security_findings(program_id, domain)}

    @app.get("/email/metadata")
    def email_metadata(program_id: int = Query(...),
                       domain: str | None = Query(default=None),
                       user=Depends(require_key)):
        return {"metadata": db.list_domain_metadata(program_id, domain)}

    @app.get("/email/whois-history")
    def email_whois_history(program_id: int = Query(...),
                            domain: str | None = Query(default=None),
                            user=Depends(require_key)):
        return {"history": db.list_whois_history(program_id, domain)}

    @app.post("/email/scan")
    async def email_scan(body: dict, user=Depends(require_perm("scan:run"))):
        from ..recon import EmailIntelligenceEngine
        engine = EmailIntelligenceEngine.for_program(db, int(body["program_id"]))
        return {"result": await engine.collect(body["target"])}

    @app.get("/web/parameters")
    def web_parameters(program_id: int = Query(...),
                       asset: str | None = Query(default=None),
                       parameter_type: str | None = Query(default=None),
                       user=Depends(require_key)):
        return {"parameters": db.list_web_parameters(
            program_id, asset, parameter_type)}

    @app.get("/web/robots")
    def web_robots(program_id: int = Query(...),
                   asset: str | None = Query(default=None),
                   user=Depends(require_key)):
        return {"robots": db.list_robots_entries(program_id, asset)}

    @app.get("/web/sitemap")
    def web_sitemap(program_id: int = Query(...),
                    asset: str | None = Query(default=None),
                    user=Depends(require_key)):
        return {"sitemap": db.list_sitemap_urls(program_id, asset)}

    @app.get("/web/favicons")
    def web_favicons(program_id: int = Query(...),
                     asset: str | None = Query(default=None),
                     user=Depends(require_key)):
        return {"favicons": db.list_favicon_fingerprints(program_id, asset)}

    @app.get("/web/technologies")
    def web_technologies(program_id: int = Query(...),
                         asset: str | None = Query(default=None),
                         category: str | None = Query(default=None),
                         user=Depends(require_key)):
        return {"technologies": db.list_technology_stacks(
            program_id, asset, category)}

    @app.post("/web/scan")
    async def web_scan(body: dict, user=Depends(require_perm("scan:run"))):
        from ..recon import WebContentIntelligenceEngine
        engine = WebContentIntelligenceEngine.for_program(
            db, int(body["program_id"]))
        return {"result": await engine.collect(body["target"])}

    @app.get("/crawl/jobs")
    def crawl_jobs(program_id: int = Query(...), user=Depends(require_key)):
        return {"jobs": db.list_crawl_jobs(program_id)}

    @app.get("/crawl/urls")
    def crawl_urls(program_id: int = Query(...),
                   job_id: int | None = Query(default=None),
                   user=Depends(require_key)):
        return {"urls": db.list_crawl_urls(program_id, job_id)}

    @app.get("/crawl/graph")
    def crawl_graph(program_id: int = Query(...),
                    job_id: int | None = Query(default=None),
                    user=Depends(require_key)):
        from ..crawl import CrawlEngine
        engine = CrawlEngine.for_program(db, program_id)
        return engine.export_graph(job_id)

    @app.get("/crawl/params")
    def crawl_params(program_id: int = Query(...),
                     job_id: int | None = Query(default=None),
                     user=Depends(require_key)):
        return {"params": db.list_crawl_params(program_id, job_id)}

    @app.get("/crawl/forms")
    def crawl_forms(program_id: int = Query(...),
                    job_id: int | None = Query(default=None),
                    user=Depends(require_key)):
        return {"forms": db.list_crawl_forms(program_id, job_id)}

    @app.post("/crawl/run")
    async def crawl_run(body: dict, user=Depends(require_perm("scan:run"))):
        from ..crawl import CrawlEngine
        engine = CrawlEngine.for_program(db, int(body["program_id"]))
        return {"result": await engine.crawl(
            body["seed"], auth_profile=body.get("auth_profile"),
            max_pages=body.get("max_pages"), max_depth=body.get("max_depth"),
            respect_robots=body.get("respect_robots"),
            render_js=body.get("render_js"))}

    @app.get("/http/observations")
    def http_observations(program_id: int = Query(...),
                          url_id: int | None = Query(default=None),
                          kind: str | None = Query(default=None),
                          limit: int = Query(1000, ge=1, le=10000),
                          user=Depends(require_key)):
        return {"observations": db.list_http_observations(
            program_id, url_id=url_id, kind=kind, limit=limit)}

    @app.post("/http/analyze")
    async def http_analyze(body: dict, user=Depends(require_perm("scan:run"))):
        from ..recon import HttpAnalysisEngine
        engine = HttpAnalysisEngine.for_program(db, int(body["program_id"]))
        return {"result": await engine.analyze_job(
            int(body["job_id"]), limit=int(body.get("limit", 500)))}

    @app.get("/js/files")
    def js_files(program_id: int = Query(...),
                 js_file_id: int | None = Query(default=None),
                 user=Depends(require_key)):
        if js_file_id is not None:
            row = db.get_js_file(program_id, js_file_id)
            return {"files": [row] if row else []}
        return {"files": db.list_js_files(program_id)}

    @app.get("/js/secrets")
    def js_secrets(program_id: int = Query(...),
                   js_file_id: int | None = Query(default=None),
                   kind: str | None = Query(default=None),
                   user=Depends(require_key)):
        return {"secrets": db.list_js_secrets(
            program_id, js_file_id=js_file_id, kind=kind)}

    @app.get("/js/endpoints")
    def js_endpoints(program_id: int = Query(...),
                     js_file_id: int | None = Query(default=None),
                     user=Depends(require_key)):
        return {"endpoints": db.list_js_endpoints(
            program_id, js_file_id=js_file_id)}

    @app.post("/js/collect")
    async def js_collect(body: dict, user=Depends(require_perm("scan:run"))):
        from ..intel.js_intel import JsAnalyzer
        engine = JsAnalyzer.for_program(db, int(body["program_id"]))
        return {"result": await engine.collect_job(
            int(body["job_id"]), limit=int(body.get("limit", 500)))}

    @app.post("/js/analyze")
    async def js_analyze(body: dict, user=Depends(require_perm("scan:run"))):
        from ..intel.js_intel import JsAnalyzer
        engine = JsAnalyzer.for_program(db, int(body["program_id"]))
        raw_job = body.get("job_id")
        return {"result": await engine.analyze(
            job_id=int(raw_job) if raw_job else None,
            limit=int(body.get("limit", 500)))}

    @app.get("/api/specs")
    def api_specs(program_id: int = Query(...), user=Depends(require_key)):
        return {"specs": db.list_api_specs(program_id)}

    @app.get("/api/endpoints")
    def api_endpoints(program_id: int = Query(...),
                      spec_id: int | None = Query(default=None),
                      user=Depends(require_key)):
        rows = db.list_api_endpoints(program_id)
        if spec_id is not None:
            rows = [row for row in rows if row.get("spec_id") == spec_id]
        return {"endpoints": rows}

    @app.get("/api/tests")
    def api_tests(program_id: int = Query(...),
                  endpoint_id: int | None = Query(default=None),
                  kind: str | None = Query(default=None),
                  user=Depends(require_key)):
        return {"tests": db.list_api_tests(
            program_id, endpoint_id=endpoint_id, kind=kind)}

    @app.post("/api/specs")
    def api_spec_import(body: dict, user=Depends(require_perm("scan:run"))):
        from ..vuln import ApiTestingEngine
        engine = ApiTestingEngine.for_program(db, int(body["program_id"]))
        return {"result": engine.import_spec(body["spec"],
                                             source=body.get("source"))}

    @app.post("/api/discover")
    def api_discover(body: dict, user=Depends(require_perm("scan:run"))):
        from ..vuln import ApiTestingEngine
        engine = ApiTestingEngine.for_program(db, int(body["program_id"]))
        raw_job = body.get("job_id")
        return {"result": engine.discover(
            job_id=int(raw_job) if raw_job else None,
            limit=int(body.get("limit", 500)))}

    @app.post("/api/test")
    async def api_test(body: dict, user=Depends(require_perm("scan:run"))):
        from ..vuln import ApiTestingEngine
        engine = ApiTestingEngine.for_program(db, int(body["program_id"]))
        raw_ids = body.get("endpoint_ids") or []
        return {"result": await engine.run_tests(
            str(body["kind"]),
            endpoint_ids=[int(i) for i in raw_ids] or None,
            limit=int(body.get("limit", 100)),
            authorized=bool(body.get("authorized", False)),
            identities=list(body.get("identities") or []))}

    @app.get("/access/profiles")
    def access_profiles(program_id: int = Query(...), user=Depends(require_key)):
        return {"profiles": db.list_auth_profiles(program_id)}

    @app.get("/access/tests")
    def access_tests(program_id: int = Query(...),
                     endpoint_id: int | None = Query(default=None),
                     kind: str | None = Query(default=None),
                     user=Depends(require_key)):
        return {"tests": db.list_access_tests(
            program_id, endpoint_id=endpoint_id, kind=kind)}

    @app.get("/access/map")
    def access_map(program_id: int = Query(...), user=Depends(require_key)):
        return {"map": db.list_permission_map(program_id)}

    @app.post("/access/profiles")
    def access_profile_add(body: dict,
                           user=Depends(require_perm("scan:run"))):
        from ..vuln import AccessTestingEngine
        engine = AccessTestingEngine.for_program(db, int(body["program_id"]))
        return {"result": engine.add_profile(
            str(body["name"]), str(body.get("role", "user")),
            str(body.get("user_ref", "")), cookies=body.get("cookies"),
            storage_state=body.get("storage_state"),
            scopes=list(body.get("scopes") or []))}

    @app.post("/access/test")
    async def access_test(body: dict, user=Depends(require_perm("scan:run"))):
        from ..vuln import AccessTestingEngine
        engine = AccessTestingEngine.for_program(db, int(body["program_id"]))
        raw_ids = body.get("endpoint_ids") or []
        return {"result": await engine.run_tests(
            str(body["kind"]),
            endpoint_ids=[int(i) for i in raw_ids] or None,
            limit=int(body.get("limit", 100)),
            authorized=bool(body.get("authorized", False)),
            profile_names=list(body.get("profiles") or []))}

    @app.post("/access/map")
    def access_map_rebuild(body: dict,
                           user=Depends(require_perm("scan:run"))):
        from ..vuln import AccessTestingEngine
        engine = AccessTestingEngine.for_program(db, int(body["program_id"]))
        return {"result": engine.rebuild_permission_map()}

    @app.get("/auth/flows")
    def auth_flows(program_id: int = Query(...),
                   kind: str | None = Query(default=None),
                   user=Depends(require_key)):
        return {"flows": db.list_auth_flows(program_id, kind=kind)}

    @app.post("/auth/analyze")
    def auth_analyze(body: dict, user=Depends(require_perm("scan:run"))):
        if not body.get("program_id"):
            raise HTTPException(status_code=400,
                                detail="program_id is required")
        from ...core.scope import ScopeError
        from ..vuln import AuthSecurityEngine
        engine = AuthSecurityEngine.for_program(db, int(body["program_id"]))
        raw_flow = body.get("flow")
        try:
            if not raw_flow and body.get("flow_id"):
                return {"result": engine.analyze_flow(int(body["flow_id"]))}
            flow = raw_flow if isinstance(raw_flow, dict) else body
            captured = engine.capture_flow(
                str(flow.get("kind") or "login"),
                str(flow.get("url") or ""),
                list(flow.get("steps") or []))
            return {"result": engine.analyze_flow(int(captured["id"]))}
        except ValueError as exc:
            status = 404 if "unknown" in str(exc) else 400
            raise HTTPException(status_code=status, detail=str(exc))
        except ScopeError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/auth/jwt")
    def auth_jwt(body: dict, user=Depends(require_perm("scan:run"))):
        if not body.get("program_id") or not str(body.get("token") or "").strip():
            raise HTTPException(status_code=400,
                                detail="program_id and token are required")
        from ..vuln import AuthSecurityEngine
        engine = AuthSecurityEngine.for_program(db, int(body["program_id"]))
        try:
            return {"result": engine.analyze_jwt(
                str(body["token"]), secret=body.get("secret"))}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/vuln/candidates")
    def vuln_candidates(program_id: int = Query(...),
                         vuln_class: str | None = Query(default=None,
                                                        alias="class"),
                         status: str | None = Query(default=None),
                         user=Depends(require_key)):
        return {"candidates": db.list_vuln_candidates(
            program_id, vuln_class=vuln_class, status=status)}

    @app.post("/vuln/scan")
    def vuln_scan(body: dict, user=Depends(require_perm("scan:run"))):
        from ...core.scope import ScopeError
        from ..vuln import VulnResearchEngine
        engine = VulnResearchEngine.for_program(db, int(body["program_id"]), cfg)
        try:
            return {"result": engine.scan(
                str(body["class"]), str(body["location"]),
                param=body.get("param"),
                method=str(body.get("method") or "GET"),
                body=body.get("body"), baseline=body.get("baseline"),
                probes=body.get("probes"), marker=body.get("marker"))}
        except (ValueError, ScopeError) as exc:
            from fastapi import HTTPException
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/browser/runs")
    def browser_runs(program_id: int = Query(...), user=Depends(require_key)):
        return {"runs": db.list_browser_runs(program_id)}

    @app.get("/validate")
    def validate_list(program_id: int = Query(...),
                      status: str | None = Query(default=None),
                      user=Depends(require_key)):
        from ..vuln import ValidationEngine
        engine = ValidationEngine.for_program(db, program_id, cfg)
        return engine.validate_run(status=status)

    @app.post("/validate")
    def validate_candidate(body: dict, user=Depends(require_perm("scan:run"))):
        from ...core.scope import ScopeError
        from ..vuln import ValidationEngine
        engine = ValidationEngine.for_program(db, int(body["program_id"]), cfg)
        try:
            return {"result": engine.validate_candidate(
                int(body["candidate_id"]))}
        except (ValueError, ScopeError) as exc:
            from fastapi import HTTPException
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/browser/run")
    def browser_run(body: dict, user=Depends(require_perm("scan:run"))):
        from ...core.scope import ScopeError
        from ..ops import BrowserAutomationEngine
        engine = BrowserAutomationEngine.for_program(db, int(body["program_id"]))
        try:
            return {"result": engine.run(
                workflow_id=body.get("workflow_id"),
                steps=body.get("steps"),
                session_id=body.get("session_id"),
                secrets=body.get("secrets"))}
        except (ValueError, ScopeError) as exc:
            from fastapi import HTTPException
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/crawler/jobs")
    def crawler_jobs(program_id: int = Query(...), user=Depends(require_key)):
        return {"jobs": db.list_crawl_jobs(program_id)}

    @app.get("/crawler/urls")
    def crawler_urls(program_id: int = Query(...),
                     job_id: int | None = Query(default=None),
                     user=Depends(require_key)):
        return {"urls": db.list_crawl_urls(program_id, job_id)}

    @app.get("/crawler/params")
    def crawler_params(program_id: int = Query(...),
                       job_id: int | None = Query(default=None),
                       user=Depends(require_key)):
        return {"params": db.list_parameters(program_id)}

    @app.get("/crawler/endpoints")
    def crawler_endpoints(program_id: int = Query(...),
                          user=Depends(require_key)):
        return {"endpoints": db.list_endpoints(program_id)}

    @app.get("/crawler/js")
    def crawler_js(program_id: int = Query(...), user=Depends(require_key)):
        return {"javascript": db.list_js_files(program_id)}

    @app.get("/crawler/technologies")
    def crawler_technologies(program_id: int = Query(...),
                             user=Depends(require_key)):
        return {"technologies": db.list_tech_hits(program_id)}

    @app.get("/crawler/stats")
    def crawler_stats(program_id: int = Query(...),
                      user=Depends(require_key)):
        return {"stats": db.crawler_stats(program_id)}

    @app.get("/parameters")
    def parameters(program_id: int = Query(...),
                   risk: str | None = Query(default=None),
                   location: str | None = Query(default=None),
                   category: str | None = Query(default=None),
                   user=Depends(require_key)):
        return {"parameters": db.list_parameter_intel(
            program_id, risk=risk, location=location, category=category)}

    @app.get("/parameters/stats")
    def parameters_stats(program_id: int = Query(...),
                         user=Depends(require_key)):
        return db.parameter_intel_stats(program_id)

    @app.post("/parameters/collect")
    def parameters_collect(body: dict,
                           user=Depends(require_perm("scan:run"))):
        from ..intel.param_intel import ParameterIntelligenceEngine
        engine = ParameterIntelligenceEngine.for_program(
            db, int(body["program_id"]))
        return {"result": engine.run()}

    @app.post("/crawler/run")
    async def crawler_run(body: dict, user=Depends(require_perm("scan:run"))):
        from ..crawler import CrawlerEngine
        engine = CrawlerEngine.for_program(db, int(body["program_id"]))
        return {"result": await engine.crawl(
            body["seed"], auth_profile=body.get("auth_profile"),
            max_pages=body.get("max_pages"), max_depth=body.get("max_depth"),
            respect_robots=body.get("respect_robots"),
            render_js=body.get("render_js"))}

    @app.post("/crawler/resume")
    async def crawler_resume(body: dict, user=Depends(require_perm("scan:run"))):
        from ..crawler import CrawlerEngine
        engine = CrawlerEngine.for_program(db, int(body["program_id"]))
        return {"result": await engine.resume(int(body["job_id"]))}

    @app.get("/recon/jobs")
    def recon_jobs(program_id: int = Query(...), user=Depends(require_key)):
        return {"sources": db.list_recon_sources(program_id)}

    @app.get("/recon/results")
    def recon_results(program_id: int = Query(...),
                      source_id: int | None = Query(default=None),
                      user=Depends(require_key)):
        return {"results": db.list_recon_results(program_id, source_id),
                "ips": db.list_ip_assets(program_id),
                "technologies": db.list_tech_hits(program_id)}

    @app.get("/recon/export")
    def recon_export(program_id: int = Query(...),
                     root: str = Query(...),
                     out_dir: str = Query(...),
                     user=Depends(require_key)):
        from ..engine_ecosystem.recon_pipeline import export_recon
        return export_recon(db, program_id, root, out_dir)

    @app.post("/recon/run")
    async def recon_run(body: dict, user=Depends(require_perm("scan:run"))):
        from ..engine_ecosystem.recon_pipeline import run_recon_sync
        result = run_recon_sync(
            db, int(body["program_id"]), [body["root"]],
            body.get("mode", "passive"), {})
        return {"result": result.to_dict(body["root"])}

    @app.post("/recon/import-nmap")
    async def recon_import_nmap(body: dict,
                                user=Depends(require_perm("scan:run"))):
        from ..engine_ecosystem.recon_pipeline import import_nmap
        result = import_nmap(db, int(body["program_id"]), body["path"])
        return {"result": result}

    @app.get("/recon/ports")
    def recon_ports(program_id: int = Query(...),
                    asset: str | None = Query(default=None),
                    user=Depends(require_key)):
        return {"assets": db.list_network_assets(program_id),
                "ports": db.list_port_observations(program_id, asset),
                "fingerprints": db.list_service_fingerprints(program_id, asset),
                "timeline": db.list_network_timeline(program_id, asset)}

    @app.get("/intelligence/whois")
    def intelligence_whois(program_id: int = Query(...),
                           domain: str | None = Query(default=None),
                           user=Depends(require_key)):
        return {"whois": db.list_whois(program_id, domain)}

    @app.get("/intelligence/dns")
    def intelligence_dns(asset: str = Query(...), user=Depends(require_key)):
        return {"dns": db.list_dns(asset)}

    @app.get("/intelligence/cert")
    def intelligence_cert(asset: str = Query(...), program_id: int = Query(...),
                          user=Depends(require_key)):
        from ..intel.intelligence import IntelStore
        store = IntelStore.for_program(db, program_id)
        return {"status": store.cert_status(asset),
                "candidates": store.discover_from_cert(asset)}

    @app.get("/intelligence/infrastructure")
    def intelligence_infra(user=Depends(require_key)):
        return {"ips": db.list_ip()}

    @app.get("/intelligence/web")
    def intelligence_web(program_id: int = Query(...), user=Depends(require_key)):
        return {"urls": db.list_web_urls(program_id)}

    @app.get("/intelligence/javascript")
    def intelligence_js(program_id: int = Query(...), user=Depends(require_key)):
        return {"files": db.list_js_files(program_id)}

    @app.get("/intelligence/apis")
    def intelligence_apis(program_id: int = Query(...), user=Depends(require_key)):
        return {"endpoints": db.list_api_endpoints(program_id)}

    @app.get("/intelligence/neighbors")
    def intelligence_neighbors(asset: str = Query(...), program_id: int = Query(...),
                               user=Depends(require_key)):
        from ..intel.intelligence import IntelStore
        return IntelStore.for_program(db, program_id).neighbors(asset)

    @app.get("/intelligence/diff")
    def intelligence_diff(program_id: int = Query(...), user=Depends(require_key)):
        from ..intel.intelligence import IntelStore
        return IntelStore.for_program(db, program_id).diff_assets()

    @app.get("/assets")
    def assets(program_id: int = Query(...),
               type_: str | None = Query(default=None, alias="type"),
               status: str | None = Query(default=None),
               tag: str | None = Query(default=None),
               min_criticality: int | None = Query(default=None, ge=0, le=100),
               limit: int = Query(100, ge=1, le=2000),
               user=Depends(require_key)):
        return {"assets": db.list_targets(
            program_id, type_, limit, status=status, tag=tag,
            min_criticality=min_criticality)}

    @app.get("/assets/relations")
    def asset_relations(program_id: int = Query(...),
                        asset: str | None = Query(default=None),
                        user=Depends(require_key)):
        return {"relations": db.list_relations(program_id, asset_value=asset)}

    @app.get("/assets/history")
    def asset_history(program_id: int = Query(...),
                      asset: str | None = Query(default=None),
                      user=Depends(require_key)):
        return {"history": db.list_asset_history(program_id, asset),
                "timeline": db.list_timeline(program_id, asset)}

    @app.get("/assets/export")
    def asset_export(program_id: int = Query(...),
                     user=Depends(require_key)):
        from ..recon import AssetIntelligenceEngine
        engine = AssetIntelligenceEngine.for_program(db, program_id)
        return {"graph": engine.snapshot()}

    @app.post("/assets/enrich")
    async def asset_enrich(body: dict,
                           user=Depends(require_perm("scan:run"))):
        from ..recon import AssetIntelligenceEngine
        engine = AssetIntelligenceEngine.for_program(db, int(body["program_id"]))
        return {"result": await engine.enrich(body["root"])}

    @app.get("/assets/{asset_id}")
    def asset_detail(asset_id: int, program_id: int = Query(...),
                     user=Depends(require_key)):
        asset = db.get_target_by_id(program_id, asset_id)
        if not asset:
            raise HTTPException(status_code=404, detail="asset not found")
        return asset

    @app.get("/assets/{asset_id}/relations")
    def asset_relations_by_id(asset_id: int, program_id: int = Query(...),
                              user=Depends(require_key)):
        asset = db.get_target_by_id(program_id, asset_id)
        if not asset:
            raise HTTPException(status_code=404, detail="asset not found")
        return {"relations": db.list_relations(
            program_id, asset_value=asset["value"])}

    @app.get("/assets/{asset_id}/history")
    def asset_history_by_id(asset_id: int, program_id: int = Query(...),
                            user=Depends(require_key)):
        asset = db.get_target_by_id(program_id, asset_id)
        if not asset:
            raise HTTPException(status_code=404, detail="asset not found")
        return {"history": db.list_asset_history(
            program_id, asset["value"]), "timeline": db.list_timeline(
            program_id, asset["value"])}

    @app.get("/assets/{asset_id}/evidence")
    def asset_evidence(asset_id: int, program_id: int = Query(...),
                       out_dir: str = Query(...),
                       user=Depends(require_key)):
        asset = db.get_target_by_id(program_id, asset_id)
        if not asset:
            raise HTTPException(status_code=404, detail="asset not found")
        from ..recon import AssetIntelligenceEngine
        engine = AssetIntelligenceEngine.for_program(db, program_id)
        return engine.evidence(asset["value"], out_dir)

    @app.get("/findings")
    def findings(severity: str | None = Query(default=None),
                 status: str | None = Query(default=None),
                 service: str | None = Query(default=None),
                 program_id: int | None = Query(default=None),
                 limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                 user=Depends(require_key)):
        return {"findings": db.list_findings(limit=limit, offset=offset, severity=severity,
                                             status=status, service=service,
                                             program_id=program_id)}

    @app.get("/findings/{finding_id}")
    def finding_detail(finding_id: int, user=Depends(require_key)):
        f = db.get_finding(finding_id)
        if not f:
            raise HTTPException(status_code=404, detail="finding not found")
        return f

    @app.get("/findings/{finding_id}/evidence")
    def finding_evidence(finding_id: int, user=Depends(require_key)):
        return {"evidence": db.list_finding_evidence(finding_id)}

    @app.post("/findings/{finding_id}/transition")
    def finding_transition(finding_id: int, body: dict,
                           user=Depends(require_perm("scan:run"))):
        from ...risk.findings import FindingWorkflow, WorkflowError
        try:
            return {"finding": FindingWorkflow(db).transition(
                finding_id, str(body["target"]),
                actor=str(body.get("actor") or "api"),
                note=str(body.get("note") or ""))}
        except (WorkflowError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/findings/promote", status_code=201)
    def finding_promote(body: dict, user=Depends(require_perm("scan:run"))):
        from ...risk.findings import FindingWorkflow
        candidate = db.get_vuln_candidate(int(body["program_id"]),
                                          int(body["candidate_id"]))
        if candidate is None:
            raise HTTPException(status_code=404, detail="unknown candidate")
        return {"finding": FindingWorkflow(db).promote_candidate(
            candidate, program_id=int(body["program_id"]),
            evidence_id=str(body.get("evidence_id") or ""))}

    @app.get("/evidence")
    def evidence_list(program_id: int = Query(...),
                      kind: str | None = Query(default=None),
                      tag: str | None = Query(default=None),
                      user=Depends(require_key)):
        from ..vuln import EvidenceStore
        return {"evidence": EvidenceStore.for_program(db, program_id).list(
            kind=kind, tag=tag)}

    @app.post("/evidence", status_code=201)
    def evidence_add(body: dict, user=Depends(require_perm("scan:run"))):
        import base64

        from ..vuln import EvidenceStore
        data = base64.b64decode(body["content_b64"]) if body.get(
            "content_b64") else None
        try:
            return {"evidence": EvidenceStore.for_program(
                db, int(body["program_id"])).add(
                str(body.get("kind") or "file"), data=data,
                path=body.get("path"), tags=body.get("tags") or [],
                metadata=body.get("metadata") or {},
                finding_id=body.get("finding_id"))}
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    # ---- Queue endpoints ----
    @app.get("/queue/stats")
    def queue_stats(user=Depends(require_key)):
        with db.session() as s:
            from sqlalchemy import func, select
            total = s.execute(select(func.count()).select_from(Job)).scalar() or 0
            queued = s.execute(select(func.count()).select_from(Job).where(Job.status == "queued")).scalar() or 0
            running = s.execute(select(func.count()).select_from(Job).where(Job.status == "running")).scalar() or 0
            done = s.execute(select(func.count()).select_from(Job).where(Job.status == "done")).scalar() or 0
            failed = s.execute(select(func.count()).select_from(Job).where(Job.status == "failed")).scalar() or 0
        return {"total": total, "queued": queued, "running": running, "done": done, "failed": failed}

    @app.get("/queue/jobs")
    def queue_jobs(status: str | None = Query(default=None),
                   limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                   user=Depends(require_key)):
        return {"jobs": db.list_jobs(status=status, limit=limit)}

    @app.get("/queue/workers")
    def queue_workers(user=Depends(require_key)):
        return {"workers": db.list_workers()}

    # ---- Recon endpoints ----
    @app.get("/recon/passive")
    def recon_passive(program_id: int = Query(...),
                      limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                      user=Depends(require_key)):
        return {"results": db.list_recon_results(program_id, source_id=None, limit=limit, offset=offset)}

    @app.get("/recon/active")
    def recon_active(program_id: int = Query(...),
                     limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                     user=Depends(require_key)):
        return {"results": db.list_recon_results(program_id, source_id=None, limit=limit, offset=offset)}

    # ---- Intelligence certificates ----
    @app.get("/intelligence/certs")
    def intelligence_certs(program_id: int = Query(...),
                           asset: str | None = Query(default=None),
                           limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                           user=Depends(require_key)):
        if asset:
            return {"certs": db.list_certs(asset, limit=limit)}
        # List certs for every target in the program (same helper the DNS
        # workspace module uses) rather than returning an empty placeholder.
        values = [str(t.get("value") or "") for t in
                  db.list_targets(program_id, limit=5000)]
        values = [v for v in values if v]
        if not values:
            return {"certs": []}
        return {"certs": db.list_certs_for_targets(values, limit=limit)}

    # ---- Intelligence recon ----
    @app.get("/intelligence/recon")
    def intelligence_recon(program_id: int = Query(...),
                           limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                           user=Depends(require_key)):
        return {"results": db.list_recon_results(program_id, source_id=None, limit=limit, offset=offset)}

    # ---- Web endpoints ----
    @app.get("/web/endpoints")
    def web_endpoints(program_id: int = Query(...),
                      limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                      user=Depends(require_key)):
        return {"endpoints": db.list_endpoints(program_id, limit=limit, offset=offset)}

    # ---- Crawl endpoints ----
    @app.get("/crawl/endpoints")
    def crawl_endpoints(program_id: int = Query(...),
                        job_id: int | None = Query(default=None),
                        limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                        user=Depends(require_key)):
        return {"endpoints": db.list_endpoints(program_id, limit=limit, offset=offset)}

    @app.get("/crawl/js")
    def crawl_js(program_id: int = Query(...),
                 limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                 user=Depends(require_key)):
        return {"files": db.list_js_files(program_id, limit=limit, offset=offset)}

    @app.get("/crawl/tech")
    def crawl_tech(program_id: int = Query(...),
                   limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                   user=Depends(require_key)):
        return {"technologies": db.list_tech_hits(program_id, limit=limit, offset=offset)}

    # ---- Schedule endpoints ----
    @app.get("/schedule")
    def schedule_list(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                      user=Depends(require_key)):
        return {"schedules": db.list_schedules()}

    @app.get("/schedule/runs")
    def schedule_runs(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                      user=Depends(require_key)):
        import json

        from sqlalchemy import select as _select

        def _run_error(raw: str | None) -> Any:
            try:
                stats = json.loads(raw or "{}")
            except (TypeError, ValueError):
                return None
            if isinstance(stats, dict):
                if stats.get("error"):
                    return stats["error"]
                for step in (stats.get("steps") or {}).values():
                    if isinstance(step, dict) and step.get("error"):
                        return step["error"]
            return None

        with db.session() as s:
            rows = s.execute(_select(AutoWorkflowRun).order_by(AutoWorkflowRun.id.desc()).limit(limit).offset(offset)).scalars().all()
            return {"runs": [{"id": r.id, "workflow_id": r.workflow_id, "status": r.status,
                              "started_at": r.started_at, "finished_at": r.finished_at, "error": _run_error(r.stats)} for r in rows]}

    # ---- Audit security ----
    @app.get("/audit/security")
    def audit_security(limit: int = Query(100, ge=1, le=1000), user=Depends(require_perm("scan:read"))):
        if audit is None:
            return {"events": []}
        events = audit.tail(limit)
        # Filter for security-related events
        security_events = [e for e in events if e.get("event", "").startswith(("security_", "scan_", "vuln_", "auth_"))]
        return {"events": security_events}

    # ---- Integrations ----
    @app.get("/integrations")
    def integrations_list(user=Depends(require_key)):
        return {"integrations": []}

    @app.get("/integrations/config")
    def integrations_config(user=Depends(require_key)):
        return {"config": {}}

    # ---- Reports bugcrowd ----
    @app.get("/reports/bugcrowd")
    def reports_bugcrowd(program_id: int = Query(...),
                         limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                         user=Depends(require_key)):
        return {"reports": db.list_finding_reports(finding_id=None)}

    # ---- Targets endpoint ----
    @app.get("/targets")
    def targets_list(program_id: int = Query(...),
                     type: str | None = Query(default=None),
                     status: str | None = Query(default=None),
                     limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                     user=Depends(require_key)):
        return {"targets": db.list_targets(program_id, type, status=status, limit=limit, offset=offset)}

    @app.get("/reports")
    def reports_list(finding_id: int | None = Query(default=None),
                     user=Depends(require_key)):
        return {"reports": db.list_finding_reports(finding_id=finding_id)}

    @app.post("/reports", status_code=201)
    def reports_generate(body: dict, user=Depends(require_perm("scan:run"))):
        from ..bugcrowd import BugcrowdReportBuilder
        finding = db.get_finding(int(body["finding_id"]))
        if finding is None:
            raise HTTPException(status_code=404, detail="unknown finding")
        pid = finding.get("program_id") or int(body.get("program_id") or 1)
        try:
            out = BugcrowdReportBuilder.for_program(db, pid).generate(
                int(body["finding_id"]), fmt=body.get("format"),
                template_name=body.get("template"))
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"report": out}

    @app.get("/tech")
    def tech_list(program_id: int | None = Query(default=None),
                  category: str | None = Query(default=None),
                  user=Depends(require_key)):
        if program_id is not None:
            asset_ids = {a["id"] for a in db.list_network_assets(program_id)}
            return {"tech": [r for r in db.list_tech_assets()
                             if r["asset_id"] in asset_ids]}
        return {"tech": db.list_technologies(category=category)}

    @app.get("/kb")
    def kb_list(program_id: int | None = Query(default=None),
                kind: str | None = Query(default=None),
                tag: str | None = Query(default=None),
                q: str | None = Query(default=None),
                user=Depends(require_key)):
        from ..intel.kb import KBStore
        store = KBStore.for_program(db, program_id or 0)
        if q:
            return {"kb": store.search(q, kind=kind, tag=tag,
                                       program_id=program_id)}
        return {"kb": store.list(kind=kind, tag=tag, program_id=program_id)}

    @app.post("/kb", status_code=201)
    def kb_add(body: dict, user=Depends(require_perm("scan:run"))):
        from ..intel.kb import KBStore
        entry = KBStore.for_program(db, int(body.get("program_id") or 0)).add(
            str(body.get("kind") or "note"), str(body.get("title") or ""),
            str(body.get("body") or ""), tags=body.get("tags") or [],
            program_id=body.get("program_id"),
            finding_id=body.get("finding_id"), asset_id=body.get("asset_id"),
            evidence_id=body.get("evidence_id"))
        return {"kb": entry}

    @app.get("/automation")
    def automation_list(program_id: int | None = Query(default=None),
                        workflow_id: int | None = Query(default=None),
                        user=Depends(require_key)):
        if workflow_id is not None:
            return {"runs": db.list_auto_runs(workflow_id)}
        return {"workflows": db.list_auto_workflows(program_id)}

    @app.post("/automation", status_code=201)
    def automation_run(body: dict, user=Depends(require_perm("scan:run"))):
        from ..ops import AutomationEngine
        engine = AutomationEngine.for_program(db, int(body["program_id"]))
        try:
            if body.get("workflow_id"):
                return {"run": engine.run(int(body["workflow_id"]),
                                          resume=bool(body.get("resume", True)))}
            wf = engine.create_workflow(
                str(body.get("name") or "workflow"),
                body.get("definition") or {"steps": body.get("steps") or []})
            return {"workflow": wf, "run": engine.run(wf["id"], resume=False)}
        except (ValueError, OSError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/analytics")
    def analytics_get(program_id: int = Query(default=1),
                      start: str | None = Query(default=None),
                      end: str | None = Query(default=None),
                      metric: str | None = Query(default=None),
                      format: str | None = Query(default=None),
                      aggregate: int = Query(default=0),
                      user=Depends(require_key)):
        from .reporting.analytics import AnalyticsEngine
        engine = AnalyticsEngine.for_program(db, program_id)
        try:
            if format:
                return {"export": engine.export(program_id, format, start, end)}
            if metric:
                return engine.trend(program_id, metric, start, end)
            if aggregate:
                engine.aggregate(program_id)
            return engine.summary(program_id, start, end)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/quality")
    def quality_audit(program_id: int = Query(default=1),
                      user=Depends(require_key)):
        from ...core.config import load_config
        from ..vuln import SecurityQualityAudit
        cfg = load_config("scanner/config.yaml")
        return SecurityQualityAudit.for_program(db, program_id, cfg).run()

    @app.post("/quality/hold", status_code=201)
    def quality_hold(body: dict, user=Depends(require_perm("scan:run"))):
        hid = db.add_legal_hold(int(body["program_id"]),
                                str(body.get("reason") or ""),
                                body.get("asset_value"))
        return {"hold_id": hid}

    @app.get("/quality/holds")
    def quality_holds_list(program_id: int | None = Query(default=None),
                           user=Depends(require_key)):
        return {"holds": db.list_legal_holds(program_id)}

    @app.delete("/quality/holds/{hold_id}")
    def quality_hold_release(hold_id: int,
                             user=Depends(require_perm("scan:run"))):
        if not db.remove_legal_hold(
                hold_id, released_by=getattr(user, "username", "api")):
            raise HTTPException(status_code=404, detail="legal hold not found")
        return {"released": True, "hold_id": hold_id}

    @app.get("/scans")
    def scans(domain_id: int | None = Query(default=None),
              program_id: int | None = Query(default=None),
              limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
              user=Depends(require_key)):
        return {"scans": db.list_scans(limit=limit, offset=offset,
                                       domain_id=domain_id,
                                       program_id=program_id)}

    @app.post("/scans", status_code=202)
    def create_scan(body: ScanRequest, user=Depends(require_perm("scan:run"))):
        if body.program_id is not None:
            db.ensure_program_active(body.program_id)
        job_id = db.enqueue_job(body.root, body.program_id)
        if body.program_id is not None:
            db.add_history(body.program_id, "scan_enqueued",
                           getattr(user, "username", "api"),
                           {"root": body.root, "job_id": job_id})
        if audit is not None:
            audit.write("scan_enqueued", root=body.root, job_id=job_id,
                        actor=getattr(user, "username", "?"))
        return {"job_id": job_id, "root": body.root, "status": "queued"}

    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard(user=Depends(require_key)):
        from ...reporting.dashboard import render
        return render(db)

    @app.post("/targets", status_code=201)
    def target_create(body: TargetIn, user=Depends(require_perm("scan:run"))):
        tid = db.upsert_target(body.program_id, body.value, body.type,
                               body.owner, body.criticality, body.metadata)
        return {"id": tid}

    @app.post("/findings", status_code=201)
    def finding_create(body: FindingIn, user=Depends(require_perm("scan:run"))):
        fid = db.record_finding(body.scan_id, body.model_dump(),
                                body.program_id)
        return {"id": fid}

    @app.get("/workflows")
    def workflows(program_id: int = Query(...), root: str = Query(...),
                  user=Depends(require_key)):
        return {"workflows": db.workflow_list(program_id, root)}

    @app.post("/workflows/run")
    async def workflow_run(body: WorkflowRunIn,
                           user=Depends(require_perm("scan:run"))):
        from ...core.config import load_config
        from ...core.scope import ProgramScope
        from ...verify.fingerprints import FingerprintDB
        from ...workflow.engine import build_engine
        cfg = load_config("scanner/config.yaml")
        engine = build_engine(db, body.program_id, body.root, cfg.model_dump(),
                              ProgramScope.from_rules(
                                  db.list_scope_rules(body.program_id)),
                              audit, None,
                              FingerprintDB.from_config(cfg.model_dump()),
                              force=body.force, checks=body.checks or None)
        results = await engine.run(body.modules or ["recon"])
        return {"results": [{"module": r.module, "status": r.status,
                             "result": r.result, "error": r.error} for r in results]}

    @app.get("/security/modules")
    def security_modules(user=Depends(require_key)):
        from ...security.engine import SecurityEngine
        return {"modules": SecurityEngine(db, 0, "").list_modules()}

    @app.get("/security/runs")
    def security_runs(program_id: int = Query(...), root: str = Query(""),
                      check: str | None = Query(default=None),
                      user=Depends(require_key)):
        return {"runs": db.list_security_runs(program_id, root, check)}

    @app.get("/security/evidence")
    def security_evidence(run_id: int = Query(...), user=Depends(require_key)):
        return {"evidence": db.list_security_evidence(run_id)}

    @app.get("/security/findings")
    def security_findings(run_id: int = Query(...), user=Depends(require_key)):
        return {"findings": db.list_security_findings(run_id)}

    @app.post("/security/run")
    async def security_run(body: SecurityRunIn,
                           user=Depends(require_perm("scan:run"))):
        from ...security.engine import SecurityEngine
        engine = SecurityEngine(db, body.program_id, body.root)
        results = await engine.run(body.checks or list(engine.modules),
                                   body.assets or None, force=body.force)
        return {"results": results}

    @app.get("/reports")
    def reports(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                user=Depends(require_key)):
        return {"reports": db.list_reports(limit=limit, offset=offset)}

    @app.get("/audit")
    def audit_events(limit: int = Query(100, ge=1, le=1000), user=Depends(require_perm("scan:read"))):
        if audit is None:
            return {"events": []}
        return {"events": audit.tail(limit)}

    @app.post("/webhook")
    def webhook(body: WebhookBody, user=Depends(require_key)):
        return {"received": True, "data": body.model_dump()}

    # ---- request tracing + usage analytics ----
    trace: dict = {"requests": 0, "by_path": defaultdict(int)}

    @app.middleware("http")
    async def _trace(request: Request, call_next):
        import uuid
        rid = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        trace["requests"] += 1
        trace["by_path"][request.url.path] += 1
        response = await call_next(request)
        response.headers["X-Request-ID"] = rid
        return response

    @app.get("/analytics")
    def analytics(user=Depends(require_key)):
        return {"requests": trace["requests"],
                "by_path": dict(trace["by_path"]),
                "db": db.stats()}

    @app.websocket("/ws/live")
    async def ws_live(ws: WebSocket):
        import asyncio
        key = ws.headers.get("x-api-key", "")
        user = auth.authenticate_key(key) if key else None
        if user is None:
            token = ws.cookies.get("gui_token", "")
            session_valid = getattr(auth, "session_valid", None)
            if token and session_valid is not None and session_valid(token):
                user = auth.decode_token(token)
        if user is None:
            await ws.close(code=4401)
            return
        await ws.accept()
        try:
            while True:
                await ws.send_json({"type": "stats", "data": db.stats()})
                await asyncio.sleep(2)
        except WebSocketDisconnect:
            return

    return app


def serve(app: FastAPI, host: str = "127.0.0.1", port: int = 8000):
    import uvicorn
    uvicorn.run(app, host=host, port=port)