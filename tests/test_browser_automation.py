import json
import os
import tempfile

from scanner.core.db import Database, SCHEMA_VERSION
from scanner.platform.browser_automation import (
    BrowserAutomationEngine, BrowserDriver)


class FakeDriver(BrowserDriver):
    """Stateful fake backend simulating a local login app."""

    def __init__(self):
        self.url = ""
        self.logged_in = False
        self.typed: list[tuple[str, str]] = []
        self.clicked: list[str] = []

    def navigate(self, url):
        self.url = url
        return {"url": url, "status": 200,
                "headers": {"Set-Cookie": "sid=abc123"},
                "body": "<html><body><form id='login'></form></body></html>"}

    def click(self, selector):
        self.clicked.append(selector)
        if selector == "#login":
            self.logged_in = True

    def type(self, selector, text):
        self.typed.append((selector, text))

    def wait(self, ms):
        pass

    def dom(self):
        if self.logged_in:
            return "<div>Welcome alice token=abc123</div>"
        return "<html><body><form id='login'></form></body></html>"

    def screenshot(self):
        return b"\x89PNG\r\n\x1a\nfake"

    def storage_state(self):
        return {"cookies": [{"name": "sid", "value": "secret-cookie"}]}


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/browser.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _engine(db, pid, **cfg):
    return BrowserAutomationEngine.for_program(
        db, pid, {"browser": {"allow_private": False, **cfg}})


def test_schema_version_is_21():
    assert SCHEMA_VERSION == "24"


def test_record_and_replay_produces_evidence():
    db, pid = _db()
    engine = _engine(db, pid)
    actions = [
        {"action": "navigate", "url": "https://example.com/login"},
        {"action": "type", "selector": "#user", "text": "alice"},
        {"action": "type", "selector": "#pass", "text": "hunter2"},
        {"action": "click", "selector": "#login"},
        {"action": "wait", "ms": 10},
    ]
    wf = engine.record("login", actions)
    assert wf["steps"][0]["action"] == "navigate"
    driver = FakeDriver()
    out = engine.run(workflow_id=wf["id"], driver=driver,
                     screenshot_dir=tempfile.mkdtemp())
    assert out["status"] == "completed"
    assert out["screenshots"] >= 1
    events = db.list_browser_events(out["run_id"])
    kinds = {e["kind"] for e in events}
    assert {"request", "response", "dom", "screenshot"} <= kinds
    assert driver.logged_in is True
    assert db.list_browser_runs(pid)
    db.close()


def test_redaction_of_cookies_and_secrets():
    db, pid = _db()
    engine = _engine(db, pid)
    driver = FakeDriver()
    out = engine.run(steps=[{"action": "navigate",
                             "url": "https://example.com/login"}],
                     driver=driver, screenshot_dir=tempfile.mkdtemp())
    events = db.list_browser_events(out["run_id"])
    blob = json.dumps(events)
    assert "abc123" not in blob          # Set-Cookie value redacted
    assert "secret-cookie" not in blob   # storage state never emitted
    assert "<redacted>" in blob
    db.close()


def test_type_secret_never_stored():
    db, pid = _db()
    engine = _engine(db, pid)
    driver = FakeDriver()
    out = engine.run(
        steps=[{"action": "type_secret", "selector": "#pass",
                "handle": "login_pw"}],
        driver=driver, secrets={"login_pw": "S3cr3tValue"},
        screenshot_dir=tempfile.mkdtemp())
    assert ("#pass", "S3cr3tValue") in driver.typed
    blob = json.dumps(db.list_browser_events(out["run_id"]))
    assert "S3cr3tValue" not in blob
    db.close()


def test_scope_guard_blocks_out_of_scope_navigation():
    db, pid = _db()
    engine = _engine(db, pid)
    driver = FakeDriver()
    try:
        engine.run(steps=[{"action": "navigate",
                           "url": "https://evil.example.net/"}],
                   driver=driver, screenshot_dir=tempfile.mkdtemp())
    except Exception as exc:  # noqa: BLE001
        assert "out-of-scope" in str(exc).lower()
    else:
        raise AssertionError("expected scope guard failure")
    # fail-fast: no browser was launched and no run was recorded
    assert driver.clicked == [] and driver.typed == []
    db.close()


def test_integration_local_app_login_and_dom_capture():
    db, pid = _db()
    engine = _engine(db, pid)
    driver = FakeDriver()
    out = engine.run(
        steps=[{"action": "navigate", "url": "https://example.com/login"},
               {"action": "type", "selector": "#user", "text": "alice"},
               {"action": "click", "selector": "#login"}],
        driver=driver, screenshot_dir=tempfile.mkdtemp())
    events = db.list_browser_events(out["run_id"])
    dom = [e for e in events if e["kind"] == "dom"]
    assert dom and "Welcome alice" in dom[-1]["payload"]["dom"]
    shots = [e for e in events if e["kind"] == "screenshot"]
    assert shots and shots[-1]["evidence_id"]
    db.close()


def test_api_routes():
    from sqlalchemy import select
    from scanner.core.db import User
    from scanner.platform.api import API
    from scanner.platform.auth import Auth

    db, pid = _db()
    auth = Auth(db)
    auth.create_user("browser", "browser@example.com", "Str0ng!Passw0rd",
                     role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "browser")).scalar_one()
    api = API(db, auth)
    status, body = api.handle(
        "GET", f"/api/browser/runs?program_id={pid}", {"X-API-Key": key}, None)
    assert status == 200 and body["runs"] == []
    # out-of-scope run is rejected without launching a browser
    status, body = api.handle(
        "POST", "/api/browser/run", {"X-API-Key": key},
        {"program_id": pid,
         "steps": [{"action": "navigate",
                    "url": "https://evil.example.net/"}]})
    assert status == 400
    db.close()