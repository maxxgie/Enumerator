import os
import tempfile

from scanner.core.db import Database
from scanner.platform.intel.param_intel import (
    ParameterIntelligenceEngine,
    classify,
    infer_datatype,
)


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/params.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def test_classify_and_datatype():
    assert classify("password")[1] == "high"
    assert classify("redirect_uri")[1] == "high"
    assert classify("file")[0] == "file_path"
    assert classify("role")[0] == "authz"
    assert classify("q")[0] == "search"
    assert classify("color")[1] == "low"
    assert infer_datatype("42") == "integer"
    assert infer_datatype("true") == "boolean"
    assert infer_datatype("https://x/y") == "url"
    assert infer_datatype("a@b.com") == "email"


def test_collect_classifies_and_persists():
    db, pid = _db()
    job = db.create_crawl_job(pid, "https://example.com/")
    db.record_crawl_param_for_url(job, "https://example.com/login",
                                  "password", "query")
    db.record_crawl_param_for_url(job, "https://example.com/search", "q",
                                  "query")
    db.record_crawl_url(job, "https://example.com/item?id=7")
    engine = ParameterIntelligenceEngine.for_program(db, pid)
    stats = engine.collect()
    assert stats["collected"] >= 3
    rows = {r["name"]: r for r in db.list_parameter_intel(pid)}
    assert rows["password"]["risk"] == "high"
    assert rows["password"]["category"] == "auth"
    assert rows["q"]["category"] == "search"
    assert rows["id"]["category"] == "object_id"
    db.close()


def test_run_generates_evidence_backed_findings():
    db, pid = _db()
    job = db.create_crawl_job(pid, "https://example.com/")
    db.record_crawl_param_for_url(job, "https://example.com/fetch",
                                  "file", "query")
    engine = ParameterIntelligenceEngine.for_program(db, pid)
    result = engine.run()
    assert result["findings_created"] >= 1
    findings = db.list_findings(program_id=pid)
    assert any(f["class"] == "dangerous-parameter" for f in findings)
    evidence = db.list_evidence_records(pid, kind="parameter")
    assert evidence
    db.close()


def test_parameter_api_and_dashboard():
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth
    from scanner.reporting.dashboard import page as dash_page

    db, pid = _db()
    job = db.create_crawl_job(pid, "https://example.com/")
    db.record_crawl_param_for_url(job, "https://example.com/x", "token",
                                  "query")
    ParameterIntelligenceEngine.for_program(db, pid).collect()
    auth = Auth(db)
    auth.create_user("op", "op@example.com", "Str0ng!Passw0rd", role="admin")
    from sqlalchemy import select

    from scanner.core.db import User
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "op")).scalar_one()
    api = API(db, auth)
    status, body = api.handle("GET", f"/api/parameters?program_id={pid}",
                              {"X-API-Key": key}, None)
    assert status == 200
    assert any(p["name"] == "token" for p in body["parameters"])
    model = dash_page(db, pid, "parameters", "admin")
    assert model["page"] == "parameters"
    db.close()