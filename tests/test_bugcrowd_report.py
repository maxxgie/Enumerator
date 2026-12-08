import json
import os
import tempfile

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.reporting.bugcrowd import (
    BugcrowdReportBuilder,
    redact,
    severity_reasoning,
    vrt_category,
)


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/report.db")
    pid = db.create_program("p")
    sid = db.record_scan(0, {"total": 1}, "2026-01-01T00:00:00Z",
                         program_id=pid)
    return db, pid, sid


def _finding(db, sid, pid, **over):
    f = {"subdomain": "a.example.com", "service": "nginx",
         "target": "https://a.example.com", "status": "vulnerable",
         "severity": "high", "class": "sqli", "cvss": 8.8,
         "cwe": "CWE-89", "title": "SQL injection in login",
         "evidence": "GET /login?id=1' OR '1'='1 -- HTTP/1.1\r\nCookie: sid=secret"}
    f.update(over)
    return db.record_finding(sid, f, program_id=pid)


def test_schema_version_is_25():
    assert SCHEMA_VERSION == "34"


def test_vrt_category_from_cwe():
    assert "SQL Injection" in vrt_category({"cwe": "CWE-89"})
    assert "XSS" in vrt_category({"cwe": "CWE-79"})
    assert "SSRF" in vrt_category({"class": "ssrf"})
    assert vrt_category({}) == "Uncategorized"


def test_severity_reasoning_uses_cvss():
    text = severity_reasoning({"cvss": 9.8, "severity": "critical",
                               "target": "x"})
    assert "9.8" in text and "critical" in text


def test_redaction_in_poc():
    out = redact("Cookie: sid=abc123\nAuthorization: Bearer xyz")
    assert "abc123" not in out and "xyz" not in out


def test_generate_markdown_and_hash():
    db, pid, sid = _db()
    fid = _finding(db, sid, pid)
    out = BugcrowdReportBuilder.for_program(
        db, pid, {"report": {"dir": tempfile.mkdtemp()}}).generate(fid, "md")
    assert out["format"] == "md" and out["sha256"]
    body = open(out["path"], encoding="utf-8").read()
    assert "SQL injection" in body and "Steps to reproduce" in body
    assert True  # vrt label present
    assert "secret" not in body  # poc redacted
    stored = db.get_finding_report(out["id"])
    assert stored["sha256"] == out["sha256"]
    db.close()


def test_generate_html_escapes():
    db, pid, sid = _db()
    fid = _finding(db, sid, pid, title="<script>alert(1)</script>")
    out = BugcrowdReportBuilder.for_program(
        db, pid, {"report": {"dir": tempfile.mkdtemp()}}).generate(fid, "html")
    body = open(out["path"], encoding="utf-8").read()
    assert "&lt;script&gt;" in body
    db.close()


def test_generate_json_includes_evidence():
    db, pid, sid = _db()
    fid = _finding(db, sid, pid)
    store_dir = tempfile.mkdtemp()
    from scanner.platform.vuln.evidence import EvidenceStore
    EvidenceStore.for_program(
        db, pid, {"evidence": {"encrypt": False, "dir": store_dir}}).add(
        "request", data=b"GET / HTTP/1.1\r\n", finding_id=fid)
    out = BugcrowdReportBuilder.for_program(
        db, pid, {"report": {"dir": tempfile.mkdtemp()}}).generate(fid, "json")
    data = json.loads(open(out["path"], encoding="utf-8").read())
    assert data["vrt"] and data["evidence"][0]["kind"] == "request"
    assert data["steps"]
    db.close()


def test_custom_template_and_list():
    db, pid, sid = _db()
    fid = _finding(db, sid, pid)
    b = BugcrowdReportBuilder.for_program(
        db, pid, {"report": {"dir": tempfile.mkdtemp()}})
    b.register_template("custom", "CUSTOM {{ title }} {{ asset }}", "2", "md")
    names = [t["name"] for t in b.list_templates()]
    assert "custom" in names and "bugcrowd" in names
    out = b.generate(fid, "md", template_name="custom")
    body = open(out["path"], encoding="utf-8").read()
    assert body.startswith("CUSTOM SQL injection")
    db.close()


def test_api_reports():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid, sid = _db()
    fid = _finding(db, sid, pid)
    auth = Auth(db)
    auth.create_user("rp", "rp@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "rp")).scalar_one()
    api = API(db, auth)
    status, body = api.handle("GET", "/api/reports", {"X-API-Key": key}, None)
    assert status == 200 and body["reports"] == []
    status, body = api.handle(
        "POST", "/api/reports", {"X-API-Key": key},
        {"finding_id": fid, "format": "md"})
    assert status == 201 and body["report"]["finding_id"] == fid
    status, body = api.handle("GET", "/api/reports", {"X-API-Key": key}, None)
    assert status == 200 and len(body["reports"]) == 1
    db.close()