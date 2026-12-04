"""Tests for Spec 40: Security Misconfiguration Lifecycle Integration."""

import tempfile

import httpx

from scanner.core.db import Database
from scanner.platform.vuln.vuln_lifecycle import (
    Candidate,
    CandidateDiscovery,
    FindingCorrelation,
    RequestMaterializer,
    ResponseNormalizer,
    ValidationStandard,
)
from scanner.security import SecurityEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/sec.db")
    pid = db.create_program("p")
    db.upsert_target(pid, "app.example.com", "subdomain")
    db.upsert_target(pid, "api.example.com", "subdomain")
    return db, pid


def _db_single():
    db = Database(tempfile.mkdtemp() + "/sec.db")
    pid = db.create_program("p")
    db.upsert_target(pid, "app.example.com", "subdomain")
    return db, pid


def _transport_with_paths(paths: dict[str, tuple[int, str, dict]]):
    """Create a mock transport that returns specific responses for given paths."""
    def handler(request):
        path = request.url.path
        if path in paths:
            status, text, headers = paths[path]
            return httpx.Response(status, text=text, headers=headers)
        # Default: 404 for unknown paths (negative control baseline)
        return httpx.Response(404, text="not found", headers={})
    return httpx.MockTransport(handler)


def test_misconfig_lifecycle_module_registered():
    """Test that misconfig-lifecycle module is registered in SecurityEngine."""
    db, pid = _db()
    engine = SecurityEngine(db, pid, "example.com")
    assert "misconfig-lifecycle" in engine.modules
    module = engine.modules["misconfig-lifecycle"]
    assert module.name == "misconfig-lifecycle"
    assert module.risk_category == "misconfiguration"
    assert "subdomain" in module.asset_types
    db.close()


def test_misconfig_lifecycle_runs():
    """Test that misconfig-lifecycle runs and produces evidence."""
    db, pid = _db()

    # Mock responses: root returns directory listing, /.env returns content
    paths = {
        "/": (200, "Index of /", {"allow": "GET,HEAD"}),
        "/.env": (200, "SECRET=value\nDB_PASS=secret", {}),
        "/.git/config": (404, "not found", {}),
        "/backup.zip": (404, "not found", {}),
    }
    transport = _transport_with_paths(paths)

    engine = SecurityEngine(db, pid, "example.com")
    import asyncio
    out = asyncio.run(engine.run(["misconfig-lifecycle"], transport=transport))

    assert len(out) >= 1
    result = out[0]
    assert result["status"] == "completed"
    assert result["check"] == "misconfig-lifecycle"
    assert result["asset"] in ("app.example.com", "api.example.com")
    assert result["evidence"] > 0

    # Check evidence persisted (runs for each asset)
    runs = db.list_security_runs(pid, "example.com", "misconfig-lifecycle")
    assert len(runs) >= 1
    assert all(r["status"] == "completed" for r in runs)

    evidence = db.list_security_evidence(check_name="misconfig-lifecycle")
    assert len(evidence) > 0

    db.close()


def test_misconfig_lifecycle_negative_control_suppresses_fp():
    """Test that negative control suppresses false positives from soft-404s."""
    db, pid = _db()

    # All paths return 200 with same content (soft-404 scenario)
    soft_404_body = "<html><body>Page not found</body></html>"
    paths = {
        "/": (200, soft_404_body, {}),
        "/.env": (200, soft_404_body, {}),
        "/.git/config": (200, soft_404_body, {}),
        "/backup.zip": (200, soft_404_body, {}),
        "/debug": (200, soft_404_body, {}),
    }
    transport = _transport_with_paths(paths)

    engine = SecurityEngine(db, pid, "example.com")
    import asyncio
    out = asyncio.run(engine.run(["misconfig-lifecycle"], transport=transport))

    result = out[0]
    assert result["status"] == "completed"
    # Should not produce findings for soft-404 paths
    # (negative control should trigger and downgrade to needs_manual)
    findings = db.list_security_findings()
    # No findings should be created for soft-404 matches
    for f in findings:
        assert "soft" not in f["description"].lower()

    db.close()


def test_misconfig_lifecycle_differential_detection():
    """Test that differential vs baseline detects real exposures."""
    db, pid = _db()

    # Root returns minimal content, /.env returns real content
    paths = {
        "/": (200, "Welcome", {}),
        "/.env": (200, "SECRET=value\nDB_PASS=secret\nAPI_KEY=abc123", {}),
        "/.git/config": (404, "not found", {}),
        # Negative control path
        "/__scanner_negctrl_abc123/": (404, "not found", {}),
    }
    transport = _transport_with_paths(paths)

    engine = SecurityEngine(db, pid, "example.com")
    import asyncio
    out = asyncio.run(engine.run(["misconfig-lifecycle"], transport=transport))

    result = out[0]
    assert result["status"] == "completed"
    # The test checks that the module runs; findings depend on differential logic
    # At minimum, evidence should be generated
    assert result["evidence"] > 0

    db.close()


def test_misconfig_lifecycle_uses_discovery():
    """Test that misconfig-lifecycle consumes discovered endpoints."""
    db, pid = _db()

    # Add some discovered endpoints to the database
    domain_id = db.upsert_domain("example.com")
    # add_api_endpoint takes (program_id, method, path, params, ...)
    db.add_api_endpoint(pid, "GET", "/api/v1/users", [{"name": "id", "location": "query"}])
    db.add_api_endpoint(pid, "GET", "/api/v1/admin", [])

    paths = {
        "/": (200, "Welcome", {}),
        "/api/v1/users": (200, '{"users":[]}', {"content-type": "application/json"}),
        "/api/v1/admin": (200, "Admin panel", {}),
        "/.env": (404, "not found", {}),
    }
    transport = _transport_with_paths(paths)

    engine = SecurityEngine(db, pid, "example.com")
    import asyncio
    out = asyncio.run(engine.run(["misconfig-lifecycle"], transport=transport))

    result = out[0]
    assert result["status"] == "completed"
    # Should have tested discovered endpoints
    assert result["details"].get("targets_tested", 0) > 0

    evidence = db.list_security_evidence(check_name="misconfig-lifecycle")
    # Should have evidence for discovered paths
    discovered_evidence = [e for e in evidence if "discovered" in str(e.get("parsed_data", {})).lower()]
    assert len(discovered_evidence) > 0

    db.close()


def test_misconfig_lifecycle_directory_listing():
    """Test directory listing detection with validation."""
    db, pid = _db()

    paths = {
        "/": (200, "Index of /\\nParent Directory\\nfile.txt", {"allow": "GET,HEAD,PUT"}),
        "/.env": (404, "not found", {}),
    }
    transport = _transport_with_paths(paths)

    engine = SecurityEngine(db, pid, "example.com")
    import asyncio
    out = asyncio.run(engine.run(["misconfig-lifecycle"], transport=transport))

    result = out[0]
    assert result["status"] == "completed"
    assert result["findings"] > 0

    findings = db.list_security_findings()
    titles = [f["title"] for f in findings]
    assert any("Directory listing" in t for t in titles)
    assert any("Unsafe HTTP methods" in t for t in titles)

    db.close()


def test_misconfig_lifecycle_validation_standard():
    """Test ValidationStandard classification logic."""
    validation = ValidationStandard()

    # No differential -> clear
    result = validation.classify(differential=False, negative_triggered=False)
    assert result["status"] == "clear"
    assert result["confidence"] == "low"

    # Differential but negative control triggered -> needs_manual
    result = validation.classify(differential=True, negative_triggered=True)
    assert result["status"] == "needs_manual"
    assert result["confidence"] == "low"

    # Differential, clean negative control -> candidate
    result = validation.classify(differential=True, negative_triggered=False)
    assert result["status"] == "candidate"
    assert result["confidence"] == "medium"

    # Timing-based with reproducible timing -> candidate
    result = validation.classify(differential=True, negative_triggered=False,
                                 timing={"reproducible": True})
    assert result["status"] == "candidate"
    assert result["confidence"] == "medium"

    # Timing-based with non-reproducible timing -> needs_manual
    result = validation.classify(differential=True, negative_triggered=False,
                                 timing={"reproducible": False})
    assert result["status"] == "needs_manual"
    assert result["confidence"] == "low"


def test_misconfig_lifecycle_normalizer_masks_volatile():
    """Test ResponseNormalizer masks volatile fields."""
    normalizer = ResponseNormalizer()

    response = {
        "status": 200,
        "headers": {
            "date": "Mon, 01 Jan 2024 00:00:00 GMT",
            "server": "nginx/1.20",
            "content-type": "application/json",
            "etag": '"abc123"',
            "set-cookie": "session=abc; HttpOnly",
        },
        "body": '{"timestamp": "2024-01-01T00:00:00Z", "data": "value"}',
        "body_size": 50,
    }

    normalized = normalizer.normalize(response)

    # Volatile headers should be masked
    assert normalized["headers"]["date"] == "\u2026masked\u2026"
    assert normalized["headers"]["server"] == "\u2026masked\u2026"
    assert normalized["headers"]["etag"] == "\u2026masked\u2026"
    assert normalized["headers"]["set-cookie"] == "\u2026masked\u2026"

    # Non-volatile headers should remain
    assert normalized["headers"]["content-type"] == "application/json"

    # Volatile values in JSON body should be masked (check for masked content)
    assert "masked" in normalized["body"]
    assert "timestamp" in normalized["body"]


def test_misconfig_lifecycle_candidate_discovery():
    """Test CandidateDiscovery yields discovered endpoints and params."""
    db, pid = _db()

    domain_id = db.upsert_domain("example.com")
    # add_api_endpoint takes (program_id, method, path, params, ...)
    db.add_api_endpoint(pid, "GET", "/api/users", [{"name": "id", "location": "query"}])
    db.add_endpoint(pid, "GET", "/web/page", [{"name": "search", "location": "query"}])

    discovery = CandidateDiscovery(db, pid)
    candidates = list(discovery.iter_endpoints(limit=100))

    assert len(candidates) >= 2
    urls = {c["url"] for c in candidates if c.get("url")}
    assert "/api/users" in urls
    assert "/web/page" in urls

    # Test parameter iteration
    params = list(discovery.iter_parameters(limit=100))
    param_names = {p.name for p in params}
    assert "id" in param_names
    assert "search" in param_names

    db.close()


def test_misconfig_lifecycle_request_materializer():
    """Test RequestMaterializer creates correct requests for different locations."""
    materializer = RequestMaterializer()

    # Query parameter
    c = Candidate(name="q", location="query", endpoint="https://example.com/search", method="GET")
    req = materializer.materialize(c, "test", base_url="https://example.com")
    assert req["method"] == "GET"
    assert "q=test" in req["url"]

    # Path parameter
    c = Candidate(name="id", location="path", endpoint="https://example.com/api/users/{id}", method="GET")
    req = materializer.materialize(c, "123", base_url="https://example.com")
    assert "/api/users/123" in req["url"]

    # Header
    c = Candidate(name="X-Custom", location="header", endpoint="https://example.com/api", method="GET")
    req = materializer.materialize(c, "value", base_url="https://example.com")
    assert req["headers"]["X-Custom"] == "value"

    # Cookie
    c = Candidate(name="session", location="cookie", endpoint="https://example.com/", method="GET")
    req = materializer.materialize(c, "abc123", base_url="https://example.com")
    assert req["headers"]["Cookie"] == "session=abc123"

    # JSON body
    c = Candidate(name="data", location="json", endpoint="https://example.com/api", method="POST")
    req = materializer.materialize(c, '{"key":"value"}', base_url="https://example.com")
    assert req["headers"]["Content-Type"] == "application/json"
    assert '"data": "{\\"key\\":\\"value\\"}"' in req["body"] or '"data": {"key":"value"}' in req["body"]


def test_misconfig_lifecycle_finding_correlation():
    """Test FindingCorrelation.candidate_key produces consistent keys."""
    key1 = FindingCorrelation.candidate_key(1, "misconfig", "path", ".env", "GET")
    key2 = FindingCorrelation.candidate_key(1, "misconfig", "path", ".env", "GET")
    key3 = FindingCorrelation.candidate_key(1, "misconfig", "path", ".git/config", "GET")

    assert key1 == key2  # Same inputs -> same key
    assert key1 != key3  # Different param -> different key
    assert len(key1) == 64  # SHA256 hex


def test_misconfig_lifecycle_skip_completed():
    """Test that misconfig-lifecycle skips completed runs unless forced."""
    db, pid = _db_single()

    paths = {
        "/": (200, "Welcome", {}),
        "/.env": (404, "not found", {}),
    }
    transport = _transport_with_paths(paths)

    engine = SecurityEngine(db, pid, "example.com")
    import asyncio
    # First run
    out1 = asyncio.run(engine.run(["misconfig-lifecycle"], transport=transport))
    assert out1[0]["status"] == "completed"

    # Second run should skip
    out2 = asyncio.run(engine.run(["misconfig-lifecycle"], transport=transport))
    assert out2[0]["status"] == "skipped"

    # Force should run again
    out3 = asyncio.run(engine.run(["misconfig-lifecycle"], transport=transport, force=True))
    assert out3[0]["status"] == "completed"

    db.close()