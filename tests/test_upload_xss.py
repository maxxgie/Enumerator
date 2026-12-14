"""Tests for the upload-xss security module and its GUI workspace view."""

import asyncio
import re
import tempfile

import httpx

from scanner.core.db import Database
from scanner.gui import workspace
from scanner.security import SecurityEngine
from scanner.security.modules import (
    _upload_accepted,
    _upload_active_type,
    _upload_dangerous,
    _upload_rejected,
)

_DANGEROUS_SERVER_EXTS = {"php", "phtml", "php5", "aspx", "jsp"}


def _db():
    db = Database(tempfile.mkdtemp() + "/upload.db")
    pid = db.create_program("example.com")
    db.upsert_target(pid, "app.example.com", "subdomain")
    return db, pid


def _seed_param_intel(db, pid):
    db.record_parameter_intel(
        pid, name="avatar", location="form",
        endpoint="https://app.example.com/avatar/upload", method="POST",
        category="upload", source="test")


def _transport(mode="accept_all"):
    stored = {}

    def serve_type(filename):
        lower = filename.lower()
        if lower.endswith(".svg"):
            return "image/svg+xml"
        if lower.endswith(".html"):
            return "text/html"
        return "text/plain"

    def handler(request):
        path = request.url.path
        if request.method == "POST" and path in ("/avatar/upload", "/upload"):
            body = request.content.decode("utf-8", "replace")
            match = re.search(r'filename="([^"]+)"', body)
            filename = match.group(1) if match else "file.txt"
            segments = filename.lower().split(".")[1:]
            if mode == "reject_all":
                return httpx.Response(400, text="upload rejected: bad file")
            if mode == "reject_dangerous" and any(
                    s in _DANGEROUS_SERVER_EXTS for s in segments):
                return httpx.Response(
                    400, text="file extension not allowed")
            stored[filename] = body
            return httpx.Response(
                201, json={"url": f"/uploads/{filename}", "name": filename},
                headers={"location": f"/uploads/{filename}"})
        if request.method == "GET" and path.startswith("/uploads/"):
            filename = path.rsplit("/", 1)[-1]
            if filename in stored:
                return httpx.Response(
                    200, text=stored[filename],
                    headers={"content-type": serve_type(filename)})
            return httpx.Response(404, text="not found")
        if request.method == "GET" and path == "/":
            return httpx.Response(200, text="<html><body>home</body></html>")
        return httpx.Response(404, text="not found")

    return httpx.MockTransport(handler)


def _run(db, pid, mode="accept_all", explicit=True, env_off=True, monkeypatch=None):
    if monkeypatch is not None and env_off:
        monkeypatch.delenv("ENUMERATOR_ENABLE_UPLOAD_XSS", raising=False)
    engine = SecurityEngine(db, pid, "example.com")
    return asyncio.run(engine.run(
        ["upload-xss"], transport=_transport(mode), force=True,
        explicit_checks=["upload-xss"] if explicit else []))


def test_upload_helpers():
    assert _upload_accepted(201, '{"ok": true}')
    assert not _upload_accepted(400, "ok")
    assert _upload_rejected(200, "file extension not allowed")
    assert _upload_rejected(403, "")
    assert _upload_active_type("image/svg+xml")
    assert _upload_active_type("text/html; charset=utf-8")
    assert not _upload_active_type("text/plain")
    assert _upload_dangerous("kilo.php")
    assert _upload_dangerous("kilo.php.txt")
    assert _upload_dangerous("kilo.txt.php")
    assert not _upload_dangerous("kilo.txt")


def test_upload_disabled_without_env_or_explicit(monkeypatch):
    monkeypatch.delenv("ENUMERATOR_ENABLE_UPLOAD_XSS", raising=False)
    db, pid = _db()
    _seed_param_intel(db, pid)
    results = _run(db, pid, explicit=False, monkeypatch=monkeypatch)
    assert results[0]["details"]["reason"] == "disabled"
    assert [e for e in db.list_security_evidence(program_id=pid)
            if e["check_name"] == "upload-xss"] == []
    db.close()


def test_upload_explicit_run_discovers_and_finds(monkeypatch):
    db, pid = _db()
    _seed_param_intel(db, pid)
    results = _run(db, pid, monkeypatch=monkeypatch)
    details = results[0]["details"]
    assert details["probed"] >= 10
    assert details["targets"][0]["source"] == "parameter-intel"
    assert details["targets"][0]["field"] == "avatar"
    assert details["targets"][0]["accepted"] is True
    assert "upload_php" in details["targets"][0]["dangerous_accepted"]

    findings = db.list_security_findings(program_id=pid)
    titles = [f["title"] for f in findings]
    assert any("stored XSS (SVG)" in t for t in titles)
    assert any("stored XSS (HTML)" in t for t in titles)
    assert any("Dangerous upload extensions accepted" in t for t in titles)

    evidence = [e for e in db.list_security_evidence(program_id=pid)
                if e["check_name"] == "upload-xss"]
    probe_ids = {e["parsed_data"].get("probe_id") for e in evidence}
    assert {"benign_txt", "upload_svg", "upload_html", "upload_php"} <= probe_ids
    svg_ev = next(e for e in evidence
                  if e["parsed_data"].get("probe_id") == "upload_svg")
    assert svg_ev["parsed_data"]["fetch_active"] is True
    assert svg_ev["parsed_data"]["marker_in_fetch"] is True
    db.close()


def test_upload_env_enables_without_explicit(monkeypatch):
    monkeypatch.setenv("ENUMERATOR_ENABLE_UPLOAD_XSS", "1")
    db, pid = _db()
    _seed_param_intel(db, pid)
    results = _run(db, pid, explicit=False, env_off=False,
                   monkeypatch=monkeypatch)
    assert results[0]["details"]["enabled_via"] == "env"
    assert results[0]["details"]["probed"] > 0
    db.close()


def test_upload_reject_dangerous_keeps_active_findings(monkeypatch):
    db, pid = _db()
    _seed_param_intel(db, pid)
    _run(db, pid, mode="reject_dangerous", monkeypatch=monkeypatch)
    titles = [f["title"] for f in db.list_security_findings(program_id=pid)]
    assert any("stored XSS" in t for t in titles)
    assert not any("Dangerous upload extensions" in t for t in titles)
    evidence = [e for e in db.list_security_evidence(program_id=pid)
                if e["check_name"] == "upload-xss"]
    php_ev = next(e for e in evidence
                  if e["parsed_data"].get("probe_id") == "upload_php")
    assert php_ev["parsed_data"]["accepted"] is False
    assert php_ev["parsed_data"]["rejected"] is True
    db.close()


def test_upload_reject_all_skips_remaining_probes(monkeypatch):
    db, pid = _db()
    _seed_param_intel(db, pid)
    results = _run(db, pid, mode="reject_all", monkeypatch=monkeypatch)
    assert results[0]["details"]["probed"] == 2
    assert db.list_security_findings(program_id=pid) == []
    db.close()


def test_upload_fallback_target_when_nothing_discovered(monkeypatch):
    db, pid = _db()
    results = _run(db, pid, monkeypatch=monkeypatch)
    target = results[0]["details"]["targets"][0]
    assert target["url"] == "https://app.example.com/upload"
    assert target["source"] == "fallback"
    assert target["accepted"] is True
    db.close()


def test_upload_workspace_rows_and_load(monkeypatch):
    db, pid = _db()
    _seed_param_intel(db, pid)
    _run(db, pid, monkeypatch=monkeypatch)

    data = workspace.load(db, pid, None, "upload-xss")
    tab_ids = [t["id"] for t in data["subtabs"]]
    assert tab_ids == ["findings", "endpoints", "probes", "evidence"]

    endpoints = next(t for t in data["subtabs"] if t["id"] == "endpoints")
    assert endpoints["result"]["rows"]
    row = endpoints["result"]["rows"][0]
    assert row["endpoint"] == "https://app.example.com/avatar/upload"
    assert row["field"] == "avatar"
    assert row["source"] == "parameter-intel"
    assert row["accepted"] is True
    assert row["active_served"] is True
    assert "upload_php" in row["dangerous_accepted"]

    probes = next(t for t in data["subtabs"] if t["id"] == "probes")
    probe_ids = {r["probe_id"] for r in probes["result"]["rows"]}
    assert {"benign_txt", "upload_svg", "upload_php"} <= probe_ids

    findings_tab = next(t for t in data["subtabs"] if t["id"] == "findings")
    assert findings_tab["result"]["rows"]
    db.close()


def test_upload_row_helpers_aggregate():
    evidence = [
        {"id": 1, "url": "https://app.example.com/up", "created_at": "t1",
         "parsed_data": {"probe_id": "benign_txt", "kind": "benign",
                         "endpoint": "https://app.example.com/up",
                         "field": "file", "source": "crawl-form",
                         "filename": "a.txt", "status": 201,
                         "accepted": True, "rejected": False}},
        {"id": 2, "url": "https://app.example.com/up", "created_at": "t2",
         "parsed_data": {"probe_id": "upload_php", "kind": "dangerous",
                         "endpoint": "https://app.example.com/up",
                         "field": "file", "source": "crawl-form",
                         "filename": "a.php", "status": 201,
                         "accepted": True, "rejected": False,
                         "fetch_active": False, "marker_in_fetch": True}},
        {"id": 3, "url": "https://app.example.com/other", "created_at": "t3",
         "parsed_data": {"unrelated": True}},
    ]
    probes = workspace._upload_probe_rows(evidence)
    assert [p["probe_id"] for p in probes] == ["benign_txt", "upload_php"]
    endpoints = workspace._upload_endpoint_rows(evidence)
    assert len(endpoints) == 1
    assert endpoints[0]["probes"] == 2
    assert endpoints[0]["dangerous_accepted"] == "upload_php"
