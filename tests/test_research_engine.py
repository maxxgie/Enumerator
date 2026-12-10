"""Tests for the vulnerability research platform layer."""

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import httpx

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.vuln.application_understanding import (
    classify_endpoint,
    profile_endpoint,
    understand_parameter,
)
from scanner.platform.vuln.evidence import EvidenceStore
from scanner.platform.vuln.hypotheses import (
    TestPlanner,
    generate_hypotheses,
)
from scanner.platform.vuln.mutation import (
    MUTATORS,
    MutationEngine,
    PayloadGenerator,
    RequestSpec,
    content_type_switch,
    nested_privilege,
    strip_auth,
)
from scanner.platform.vuln.research_assistant import ResearchAssistant
from scanner.platform.vuln.response_analysis import (
    analyze_response,
    diff_responses,
)


def _db(tmp: str | None = None):
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    from conftest import make_database

    path = (tmp or tempfile.mkdtemp()) + "/research.db"
    db = make_database(path)
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _classes(url, method="GET", content_type="", params=None):
    return [c["classification"] for c in
            classify_endpoint(url, method, content_type, params or [])]


def _hyp_map(profile):
    return {h["category"]: h for h in generate_hypotheses(profile)}


# --------------------------------------------------------------------------
# Schema / persistence
# --------------------------------------------------------------------------

def test_schema_version_36():
    assert SCHEMA_VERSION == "37"


def test_profile_hypothesis_mutation_persistence_roundtrip():
    db, pid = _db()
    profile = profile_endpoint("https://app.example.com/api/orders/41")
    profile_id = db.upsert_endpoint_profile(pid, profile["url"],
                                            profile["method"], profile)
    stored = db.get_endpoint_profile(pid, profile["url"])
    assert stored["id"] == profile_id
    assert "orders" in stored["classifications"]
    assert stored["params"][0]["kind"] == "object_reference"

    # Upsert updates in place rather than duplicating.
    profile2 = profile_endpoint("https://app.example.com/api/orders/41")
    again = db.upsert_endpoint_profile(pid, profile2["url"],
                                       profile2["method"], profile2)
    assert again == profile_id
    assert len(db.list_endpoint_profiles(pid)) == 1

    hid = db.add_hypothesis(pid, profile["url"], "authorization_missing",
                            "Objects may not be ownership checked",
                            priority=90, profile_id=profile_id)
    hid2 = db.add_hypothesis(pid, profile["url"], "authorization_missing",
                             "Objects may not be ownership checked",
                             priority=95, profile_id=profile_id)
    assert hid == hid2
    rows = db.list_hypotheses(pid, category="authorization_missing")
    assert len(rows) == 1 and rows[0]["priority"] == 95
    assert db.set_hypothesis_status(hid, "testing")
    assert db.list_hypotheses(pid, status="testing")[0]["id"] == hid

    mid = db.record_mutation(pid, profile["url"], "strip_auth",
                             "remove credentials",
                             behavior_changed=True, evidence_id=None)
    changed = db.list_mutations(pid, behavior_changed=True)
    assert [m["id"] for m in changed] == [mid]
    assert db.list_mutations(pid, behavior_changed=False) == []
    db.close()


def test_recommendations_and_learning_clamp():
    db, pid = _db()
    rid = db.add_recommendation(pid, "endpoint", "https://x.test/a",
                                "Validate IDOR", priority=80)
    rid2 = db.add_recommendation(pid, "endpoint", "https://x.test/a",
                                 "Validate IDOR", priority=90)
    assert rid == rid2
    rows = db.list_recommendations(pid)
    assert len(rows) == 1 and rows[0]["priority"] == 90
    assert db.set_recommendation_status(rid, "done")
    assert db.list_recommendations(pid) == []

    db.record_learning(pid, "authorization_missing", "confirmed", 100)
    db.record_learning(pid, "authorization_missing", "confirmed", 100)
    db.record_learning(pid, "csrf", "denied", -100)
    adjustments = db.learning_adjustments(pid)
    assert adjustments["authorization_missing"] == 40  # clamped
    assert adjustments["csrf"] == -40  # clamped
    db.close()


# --------------------------------------------------------------------------
# Application understanding
# --------------------------------------------------------------------------

def test_classify_endpoint_taxonomy():
    assert "authentication" in _classes("https://x.test/login")
    assert "authentication" in _classes(
        "https://x.test/460796650181794452020933199395305035434/login")
    assert "api" in _classes("https://x.test/api/users/123")
    assert "administration" in _classes("https://x.test/admin/users")
    assert "password_reset" in _classes("https://x.test/password/reset")
    # Bare 'reset' segments are not password-reset flows.
    assert "password_reset" not in _classes(
        "https://x.test/resetbutton/123")
    assert "static_resource" in _classes("https://x.test/static/app.css")
    assert "graphql" in _classes("https://x.test/graphql", method="POST",
                                 content_type="application/json")
    assert "file_upload" in _classes(
        "https://x.test/upload", method="POST",
        params=["file", "filename"])
    assert "search" in _classes("https://x.test/search?q=test")
    assert "profile" in _classes("https://x.test/4607/saveprofile")
    assert "health" in _classes("https://x.test/health")


def test_understand_parameter_kinds_and_sensitivity():
    assert understand_parameter("is_author", "true", "form")["kind"] \
        == "boolean_flag"
    assert understand_parameter("is_author", "true", "form")["sensitivity"] \
        == "high"
    assert understand_parameter("oldpw", "", "form", "password")["kind"] \
        == "auth_token"
    assert understand_parameter("csrf_token", "x", "form")["kind"] \
        == "csrf_token"
    assert understand_parameter("user_id", "41")["kind"] \
        in {"identifier", "object_reference"}
    assert understand_parameter("amount", "10")["kind"] == "amount"
    assert understand_parameter("next", "/home")["kind"] == "redirect"
    assert understand_parameter("filename", "a.txt")["kind"] == "filename"
    assert understand_parameter("query", "shoes")["kind"] == "search_value"
    email = understand_parameter("email", "a@b.example.com")
    assert email["sensitivity"] == "high"
    assert email["datatype"] == "email"


def test_profile_endpoint_saveprofile_and_path_ids():
    profile = profile_endpoint(
        "https://x.test/4607/saveprofile", "POST", "",
        [{"name": "is_author", "value_sample": "true", "location": "form"}],
        [{"fields": [{"name": "oldpw", "type": "password"},
                     {"name": "icon", "type": "text"}]}])
    assert "profile" in profile["classifications"]
    assert profile["auth_required"] == "yes"
    assert profile["authorization_expected"] is True
    assert profile["risk"] == "high"
    kinds = {p["name"]: p["kind"] for p in profile["params"]}
    assert kinds["is_author"] == "boolean_flag"
    assert kinds["oldpw"] == "auth_token"

    orders = profile_endpoint("https://x.test/api/orders/41")
    path_params = [p for p in orders["params"] if p["location"] == "path"]
    assert path_params and path_params[0]["kind"] == "object_reference"
    # Leading instance-prefix segment is not an object reference.
    prefixed = profile_endpoint("https://x.test/4607/saveprofile")
    assert not [p for p in prefixed["params"]
                if p["location"] == "path"]


# --------------------------------------------------------------------------
# Hypotheses + planner
# --------------------------------------------------------------------------

def test_hypotheses_mass_assignment_admin_csrf():
    profile = profile_endpoint(
        "https://x.test/4607/saveprofile", "POST", "",
        [{"name": "is_author", "value_sample": "true", "location": "form"}],
        [{"fields": [{"name": "oldpw", "type": "password"}]}])
    hyps = _hyp_map(profile)
    assert hyps["mass_assignment_privilege"]["priority"] >= 85
    assert hyps["csrf"]["priority"] >= 70
    assert hyps["business_logic_profile_tamper"]["priority"] >= 75

    admin = _hyp_map(profile_endpoint("https://x.test/admin/users"))
    assert admin["admin_authorization_missing"]["priority"] == 95

    orders = _hyp_map(profile_endpoint("https://x.test/api/orders/41"))
    assert orders["authorization_missing"]["priority"] == 90
    assert "business_logic_status_tamper" in orders


def test_hypotheses_business_logic_checkout_and_files():
    checkout = _hyp_map(profile_endpoint(
        "https://x.test/checkout", "POST", "",
        [{"name": "amount", "value_sample": "10", "location": "form"}]))
    assert "business_logic_price_tamper" in checkout
    assert "business_logic_workflow_skip" in checkout

    upload = _hyp_map(profile_endpoint(
        "https://x.test/upload", "POST", "",
        [{"name": "file", "value_sample": "a.txt", "location": "form"}]))
    assert "file_upload_validation" in upload

    reset = _hyp_map(profile_endpoint("https://x.test/password/reset"))
    assert "password_reset_abuse" in reset


def test_planner_maps_to_existing_engines_and_authorization():
    profile = profile_endpoint(
        "https://x.test/4607/saveprofile", "POST", "",
        [{"name": "is_author", "value_sample": "true", "location": "form"}],
        [{"fields": [{"name": "oldpw", "type": "password"}]}])
    plan = TestPlanner().plan_for_profile(profile)
    by_key = {(s["engine"], s["kind"]): s for s in plan["steps"]}
    mass = by_key[("business_logic", "run_mass_assignment")]
    assert mass["authorized_required"] is True
    assert mass["priority"] >= 85
    # CSRF posture analysis is safe/read-only; the probe is gated.
    assert by_key[("csrf", "analyze")]["authorized_required"] is False
    assert by_key[("csrf", "probe_exploit")]["authorized_required"] is True
    # Steps are priority ordered.
    priorities = [s["priority"] for s in plan["steps"]]
    assert priorities == sorted(priorities, reverse=True)

    adjusted = TestPlanner().plan_for_profile(
        profile, adjustments={"mass_assignment_privilege": -50})
    adj = {(s["engine"], s["kind"]): s for s in adjusted["steps"]}
    assert adj[("business_logic", "run_mass_assignment")]["priority"] == 40


def test_planner_admin_vertical_step():
    plan = TestPlanner().plan_for_profile(
        profile_endpoint("https://x.test/admin/users"))
    kinds = {(s["engine"], s["kind"]) for s in plan["steps"]}
    assert ("access_control", "vertical") in kinds
    assert ("access_control", "horizontal") in kinds


# --------------------------------------------------------------------------
# Payload generation + mutators (pure)
# --------------------------------------------------------------------------

def test_payload_generator_contexts():
    gen = PayloadGenerator()
    assert "42" in gen.values_for("identifier", "41")
    assert "0" in gen.values_for("amount")
    assert all("example.invalid" in v for v in gen.values_for("email"))
    assert any(v.endswith(".txt") for v in gen.values_for("filename"))
    assert "admin" in gen.values_for("role")
    assert gen.values_for("unknown_kind")
    bodies = gen.json_body({"price": 10, "qty": 1}, "amount")
    assert bodies and bodies[0]["price"] == "0"
    assert "__schema" in gen.graphql_body("introspection")


def test_mutators_pure_transformations():
    spec = RequestSpec(
        method="POST", url="https://x.test/api/orders/41?expand=items",
        headers={"Authorization": "Bearer t", "Cookie": "sid=1",
                 "X-Custom": "keep", "Content-Type": "application/x-www-form-urlencoded"},
        body="amount=10&is_author=false")
    stripped = strip_auth(spec)
    assert "Authorization" not in stripped.headers
    assert "Cookie" not in stripped.headers
    assert stripped.headers["X-Custom"] == "keep"
    assert "Authorization" in spec.headers  # original untouched

    assert MUTATORS["neighbor_id"](spec, "expand", "owner").params["expand"] \
        == "owner"

    switched = content_type_switch(spec)
    assert switched.headers["Content-Type"] == "application/json"
    assert json.loads(switched.body)["amount"] == "10"

    nested = nested_privilege(spec)
    from urllib.parse import parse_qs
    form = parse_qs(nested.body)
    assert form["role"] == ["admin"]
    assert form["is_author"] == ["true"]
    # JSON bodies get the nested structure too.
    json_spec = RequestSpec(method="POST", url="https://x.test/save",
                            headers={"Content-Type": "application/json"},
                            body='{"amount": 10, "is_author": false}')
    data = json.loads(nested_privilege(json_spec).body)
    assert data["role"] == "admin" and data["is_author"] is True
    assert data["user"]["role"] == "admin"

    assert "strip_auth" in MUTATORS and "cookie_tamper" in MUTATORS
    assert "encoding_mutation" in MUTATORS


# --------------------------------------------------------------------------
# Response analysis
# --------------------------------------------------------------------------

def test_response_analysis_and_diff():
    base = analyze_response(200, {"Content-Type": "application/json"},
                            '{"id":1,"user":{"password_hash":"x"}}')
    assert base["is_json"]
    assert "user.password_hash" in base["sensitive_keys"]

    denied = analyze_response(403, {"Content-Type": "application/json"},
                              '{"error":"permission denied"}')
    assert "permission_signal" in denied["flags"]
    diff = diff_responses(base, denied)
    assert diff["behavior_changed"] is True
    assert diff["meaningfulness"] >= 30
    assert diff["permission_signal"] is True

    same = diff_responses(base, analyze_response(
        200, {"Content-Type": "application/json"},
        '{"id":2,"user":{"password_hash":"y"}}'))
    assert same["behavior_changed"] is False
    assert same["meaningfulness"] < 30


# --------------------------------------------------------------------------
# Mutation engine (transport-injected)
# --------------------------------------------------------------------------

def _handler(request: httpx.Request) -> httpx.Response:
    if "Authorization" in request.headers or "Cookie" in request.headers:
        return httpx.Response(
            200, json={"id": 41, "owner": "me"},
            headers={"Content-Type": "application/json"})
    return httpx.Response(401, json={"error": "unauthorized"})


def test_mutation_engine_strip_auth_records_behavior_change():
    db, pid = _db()
    engine = MutationEngine.for_program(
        db, pid, transport=httpx.MockTransport(_handler))
    spec = RequestSpec(method="GET",
                       url="https://app.example.com/api/orders/41",
                       headers={"Authorization": "Bearer t"})
    out = engine.execute(strip_auth(spec), "strip_auth",
                         baseline_spec=spec)
    assert out["executed"] is True
    assert out["behavior_changed"] is True
    assert out["diff"]["permission_signal"] is True
    rows = db.list_mutations(pid, behavior_changed=True)
    assert len(rows) == 1 and rows[0]["kind"] == "strip_auth"
    db.close()


def test_mutation_engine_blocks_unauthorized_state_change():
    db, pid = _db()
    calls = []

    def handler(request):
        calls.append(request.method)
        return _handler(request)

    engine = MutationEngine.for_program(
        db, pid, transport=httpx.MockTransport(handler))
    spec = RequestSpec(method="POST", url="https://app.example.com/save",
                       headers={"Authorization": "Bearer t"}, body="a=1")
    blocked = engine.execute(spec, "param_value")
    assert blocked["executed"] is False and blocked["blocked"] is True
    assert calls == []  # nothing was sent
    assert db.list_mutations(pid) == []

    allowed = engine.execute(spec, "param_value", authorized=True)
    assert allowed["executed"] is True
    assert calls == ["POST", "POST"]  # baseline + mutated
    db.close()


def test_mutation_engine_no_change_and_evidence_artifact(tmp_path):
    db, pid = _db()
    store = EvidenceStore.for_program(
        db, pid, cfg={"evidence": {
            "dir": str(tmp_path / "evidence"),
            "audit_log": str(tmp_path / "audit.jsonl"),
            "encrypt": False}})
    engine = MutationEngine.for_program(
        db, pid, transport=httpx.MockTransport(_handler),
        evidence_store=store)
    spec = RequestSpec(method="GET",
                       url="https://app.example.com/api/orders/41",
                       headers={"Authorization": "Bearer t"})
    changed = engine.execute(strip_auth(spec), "strip_auth",
                             baseline_spec=spec)
    assert changed["evidence_id"] is not None
    row = db.get_evidence(changed["evidence_id"])
    assert row is not None and row["kind"] == "log"

    same = engine.execute(spec, "strip_auth", baseline_spec=spec.copy())
    assert same["behavior_changed"] is False
    db.close()


# --------------------------------------------------------------------------
# Research assistant: build_all, confidence, validation, chains
# --------------------------------------------------------------------------

def _seed_app(db, pid):
    job = db.create_crawl_job(pid, "https://app.example.com/")
    u1 = db.record_crawl_url(job, "https://app.example.com/login", "GET",
                             status=200, content_type="text/html")
    db.record_crawl_param(u1, "next", "query", "/dashboard")
    u2 = db.record_crawl_url(job, "https://app.example.com/4607/saveprofile",
                             "GET", status=200, content_type="text/html")
    db.record_crawl_form(
        u2, "https://app.example.com/4607/saveprofile", "POST",
        [{"name": "oldpw", "type": "password"},
         {"name": "is_author", "type": "checkbox"}])
    db.record_crawl_url(job, "https://app.example.com/api/orders/41", "GET",
                        status=200, content_type="application/json",
                        response_headers={
                            "Set-Cookie": "sessionid=abc; HttpOnly"})
    return job


def test_build_all_profiles_hypotheses_recommendations():
    db, pid = _db()
    _seed_app(db, pid)
    assistant = ResearchAssistant.for_program(db, pid)
    out = assistant.build_all()
    assert out["profiles_built"] >= 3
    assert out["hypotheses"] > 0
    assert out["recommendations"] > 0
    assert db.list_endpoint_profiles(pid)
    assert db.list_hypotheses(pid, category="mass_assignment_privilege")
    assert db.list_hypotheses(pid, category="authorization_missing")
    assert db.list_recommendations(pid)
    # Login discovered but no reset endpoint -> auth gap surfaced.
    assert any("password" in g.lower() for g in out["auth_gaps"])
    db.close()


def _finding(db, pid, **over):
    sid = db.record_scan(0, {"total": 1}, "2026-01-01T00:00:00Z",
                         program_id=pid)
    payload = {"subdomain": "app.example.com", "status": "vulnerable",
               "risk": {"severity": "high"}, "title": "IDOR on orders",
               "class": "idor",
               "target": "https://app.example.com/api/orders/41",
               "confidence": "high",
               "evidence": "Cross-account read returned the foreign order "
                           "body with the seeded marker value."}
    payload.update(over)
    return db.record_finding(sid, payload, program_id=pid)


def test_finding_confidence_validation_and_explain():
    db, pid = _db()
    _seed_app(db, pid)
    assistant = ResearchAssistant.for_program(db, pid)
    assistant.build_all()

    weak = _finding(db, pid, confidence="low", evidence="",
                    risk={"severity": "low"}, title="Weak candidate")
    weak_out = assistant.validate_finding(weak)
    assert weak_out["verdict"] == "insufficient-evidence"
    assert weak_out["assessment"]["score"] < 35

    fid = _finding(db, pid)
    engine = MutationEngine.for_program(
        db, pid, transport=httpx.MockTransport(_handler))
    spec = RequestSpec(method="GET",
                       url="https://app.example.com/api/orders/41",
                       headers={"Authorization": "Bearer t"})
    engine.execute(strip_auth(spec), "strip_auth", baseline_spec=spec)

    out = assistant.validate_finding(fid)
    assert out["verdict"] == "validated"
    assert out["checks"]["has_behavioral_oracle"] is True

    explained = assistant.explain_finding(fid)
    assert explained["assessment"]["score"] >= 55
    assert any("Confidence" in line for line in explained["narrative"])
    assert explained["next_steps"]

    db.update_finding(fid, {"fp_confirmed": True})
    fp = assistant.assess_finding(db.get_finding(fid))
    assert fp["label"] == "likely-false-positive"
    assert fp["score"] <= 20
    assert assistant.validate_finding(fid)["verdict"] == "false-positive-risk"
    db.close()


def test_learning_shifts_confidence_and_plans():
    db, pid = _db()
    _seed_app(db, pid)
    assistant = ResearchAssistant.for_program(db, pid)
    assistant.build_all()
    fid = _finding(db, pid)
    before = assistant.assess_finding(db.get_finding(fid))["score"]
    assistant.record_outcome("idor", "confirmed", 10, "oracle-confirmed")
    after = assistant.assess_finding(db.get_finding(fid))["score"]
    assert after == before + 10
    db.close()


def test_attack_chain_links_asset_endpoint_mutation_finding():
    db, pid = _db()
    _seed_app(db, pid)
    assistant = ResearchAssistant.for_program(db, pid)
    assistant.build_all()
    fid = _finding(db, pid)
    engine = MutationEngine.for_program(
        db, pid, transport=httpx.MockTransport(_handler))
    spec = RequestSpec(method="GET",
                       url="https://app.example.com/api/orders/41",
                       headers={"Authorization": "Bearer t"})
    engine.execute(strip_auth(spec), "strip_auth", baseline_spec=spec)

    chain = assistant.build_attack_chain(finding_id=fid)
    types = [n["node_type"] for n in chain["nodes"]]
    assert types[0] == "asset"
    assert "endpoint" in types and "finding" in types
    assert "mutation" in types
    assert chain["edges"]
    full = db.get_attack_path_full(chain["path_id"])
    assert full and len(full["nodes"]) == len(chain["nodes"])
    assert chain["score"] > 0
    db.close()


def test_explain_endpoint_offline_profile():
    db, pid = _db()
    assistant = ResearchAssistant.for_program(db, pid)
    out = assistant.explain_endpoint("https://app.example.com/admin/users")
    assert out["profile"] is not None
    assert any(h["category"] == "admin_authorization_missing"
               for h in out["hypotheses"])
    assert out["plan"]["steps"]
    db.close()


# --------------------------------------------------------------------------
# Workflow + CLI + import regression
# --------------------------------------------------------------------------

def test_workflow_module_registered_and_runs():
    from scanner.workflow.workflows import MODULES, research
    spec = next((m for m in MODULES if m.name == "research"), None)
    assert spec is not None
    assert spec.dependencies == ["parameters"]

    db, pid = _db()
    _seed_app(db, pid)
    ctx = SimpleNamespace(db=db, program_id=pid, cfg_dict={})
    out = asyncio.run(research(ctx))
    assert out["profiles_built"] >= 3
    assert out["hypotheses"] > 0
    db.close()


def test_research_cli_end_to_end(tmp_path):
    from click.testing import CliRunner

    from scanner.main import cli

    db, pid = _db(str(tmp_path))
    db_path = str(tmp_path / "research.db")
    _seed_app(db, pid)
    fid = _finding(db, pid)
    db.close()

    runner = CliRunner()

    def invoke(*args):
        result = runner.invoke(cli, list(args))
        assert result.exit_code == 0, result.output
        return result.output

    out = invoke("research", "build", "--program", str(pid),
                 "--db", db_path)
    assert "Profiles built" in out
    out = invoke("research", "hypotheses", "--program", str(pid),
                 "--db", db_path, "--json")
    data = json.loads(out[out.index("{"):])
    assert data["hypotheses"]
    out = invoke("research", "recommendations", "--program", str(pid),
                 "--db", db_path)
    assert "Validate" in out or "Run planned" in out
    out = invoke("endpoint", "profile", "--program", str(pid),
                 "--url", "https://app.example.com/api/orders/41",
                 "--db", db_path)
    assert "orders" in out
    out = invoke("findings", "validate", str(fid), "--db", db_path)
    assert "verdict:" in out
    out = invoke("findings", "explain", str(fid), "--db", db_path,
                 "--json")
    data = json.loads(out[out.index("{"):])
    assert data["assessment"]["score"] >= 0
    out = invoke("attack-paths", "chain", "--program", str(pid),
                 "--finding", str(fid), "--db", db_path)
    assert "Attack chain" in out and "endpoint" in out
    out = invoke("research", "learn", "--program", str(pid),
                 "--subject", "idor", "--outcome", "confirmed",
                 "--delta", "5", "--db", db_path)
    assert "Recorded learning" in out


def test_param_intel_first_import_no_circular_failure():
    repo = Path(__file__).resolve().parent.parent
    result = subprocess.run(
        [sys.executable, "-c",
         ("import scanner.platform.intel.param_intel;"
         "import scanner.platform.vuln;"
         "from scanner.platform.vuln import ResearchAssistant;"
         "print('ok')")],
        cwd=str(repo), capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert "ok" in result.stdout
