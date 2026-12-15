"""Tests for trust-boundary / application-flow deep assessment reasoning."""

import asyncio
import json
import os
import tempfile
from types import SimpleNamespace

from scanner.platform.vuln.deep_assessment import (
    DeepAssessmentEngine,
    analyse_parameter,
    annotate_parameters,
    boundary_hypotheses,
    flow_hypotheses,
    infer_flows,
)
from scanner.platform.vuln.hypotheses import TestPlanner, generate_hypotheses


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    from conftest import make_database

    db = make_database(os.path.join(tempfile.mkdtemp(), "deep.db"))
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _profile(url="https://shop.example.com/account/update", method="POST",
             classifications=("profile",), params=()):
    return {"url": url, "method": method,
            "classifications": list(classifications),
            "params": [dict(p) for p in params]}


HIDDEN_ROLE = {"name": "role", "kind": "role", "location": "hidden",
               "value_sample": "user"}


def test_hidden_value_is_client_unverified_boundary():
    boundary = analyse_parameter(HIDDEN_ROLE, {"profile"})
    assert boundary["source_trust"] == "client_unverified"
    assert boundary["sink"] == "authorization_decision"
    assert boundary["risk_points"] >= 40
    assert any("hidden" in s for s in boundary["signals"])


def test_visible_form_value_is_not_unverified():
    boundary = analyse_parameter(
        {"name": "role", "kind": "role", "location": "form"}, {"profile"})
    assert boundary["source_trust"] == "client"
    profile = _profile(params=[{"name": "role", "kind": "role",
                                "location": "form"}])
    categories = {h["category"] for h in boundary_hypotheses(profile)}
    assert "client_side_control_reliance" not in categories


def test_boundary_hypothesis_categories():
    profile = _profile(params=[
        HIDDEN_ROLE,
        {"name": "__VIEWSTATE", "kind": "other", "location": "hidden",
         "value_sample": "A" * 60},
        {"name": "file", "kind": "path", "location": "query",
         "value_sample": "../docs/readme.txt"},
    ])
    categories = {h["category"] for h in boundary_hypotheses(profile)}
    assert "client_side_control_reliance" in categories
    assert "opaque_client_state" in categories
    assert "canonicalization_boundary" in categories


def test_workflow_state_trust_requires_state_changing_method():
    params = [{"name": "order_status", "kind": "other", "location": "form"}]
    get_profile = _profile(method="GET", params=params)
    post_profile = _profile(method="POST", params=params)
    assert "workflow_state_trust" not in {
        h["category"] for h in boundary_hypotheses(get_profile)}
    assert "workflow_state_trust" in {
        h["category"] for h in boundary_hypotheses(post_profile)}


def test_annotate_parameters_attaches_boundary_without_mutating():
    params = [dict(HIDDEN_ROLE)]
    annotated = annotate_parameters(params, ["profile"])
    assert annotated[0]["trust_boundary"]["source_trust"] == \
        "client_unverified"
    assert annotated[0]["trust_boundary"]["sink"] == \
        "authorization_decision"
    assert "trust_boundary" not in params[0]


def _flow_profiles(final_params):
    return [
        _profile("https://shop.example.com/shop/cart", "GET", ("web_page",),
                 [{"name": "cart_id", "kind": "identifier",
                   "location": "query"}]),
        _profile("https://shop.example.com/shop/review", "POST",
                 ("checkout",),
                 [{"name": "cart_id", "kind": "identifier",
                   "location": "hidden"}]),
        _profile("https://shop.example.com/shop/pay", "POST", ("payments",),
                 final_params),
    ]


def test_flow_inference_and_sequence_binding_lowers_priority():
    plain = flow_hypotheses(_flow_profiles(
        [{"name": "cart_id", "kind": "identifier", "location": "hidden"}]))
    bound = flow_hypotheses(_flow_profiles([
        {"name": "cart_id", "kind": "identifier", "location": "hidden"},
        {"name": "csrf_token", "kind": "csrf_token", "location": "hidden"}]))
    assert plain and plain[0]["category"] == "workflow_state_skip"
    flows = infer_flows(_flow_profiles(
        [{"name": "cart_id", "kind": "identifier", "location": "hidden"}]))
    assert flows and flows[0]["sequence_binding_observed"] is False
    assert bound[0]["priority"] == plain[0]["priority"] - 12


def test_generate_hypotheses_and_planner_gates():
    profile = _profile(params=[HIDDEN_ROLE,
                               {"name": "__VIEWSTATE", "kind": "other",
                                "location": "hidden",
                                "value_sample": "A" * 60}])
    profile["auth_required"] = "yes"
    categories = {h["category"] for h in generate_hypotheses(profile)}
    assert "client_side_control_reliance" in categories
    assert "opaque_client_state" in categories

    plan = TestPlanner().plan_for_profile(profile)
    by_kind = {(s["engine"], s["kind"]): s for s in plan["steps"]}
    mass = by_kind[("business_logic", "run_mass_assignment")]
    assert mass["authorized_required"] is True
    review = by_kind[("manual", "opaque_state_review")]
    assert review["authorized_required"] is False


def _seed_profiles(db, pid):
    db.upsert_endpoint_profile(pid, "https://shop.example.com/account/update",
                               "POST", {
                                   "classifications": ["profile"],
                                   "auth_required": "yes",
                                   "params": [HIDDEN_ROLE],
                                   "risk": "high", "confidence": 80})
    db.upsert_endpoint_profile(pid, "https://shop.example.com/shop/cart",
                               "GET", {
                                   "classifications": ["web_page"],
                                   "params": [{"name": "cart_id",
                                               "kind": "identifier",
                                               "location": "query"}],
                                   "risk": "low", "confidence": 70})
    db.upsert_endpoint_profile(pid, "https://shop.example.com/shop/pay",
                               "POST", {
                                   "classifications": ["payments"],
                                   "params": [{"name": "cart_id",
                                               "kind": "identifier",
                                               "location": "hidden"}],
                                   "risk": "high", "confidence": 70})


def test_engine_run_persists_hypotheses_and_is_idempotent():
    db, pid = _db()
    _seed_profiles(db, pid)
    engine = DeepAssessmentEngine.for_program(db, pid)

    first = engine.run()
    assert first["profiles"] == 3
    assert first["boundaries"] >= 3
    assert first["hypotheses"] >= 1
    assert first["flow_hypotheses"] >= 1
    assert first["annotated_profiles"] >= 1
    # Boundary annotations persist on the stored profiles.
    profiles = {p["url"]: p for p in db.list_endpoint_profiles(pid)}
    boundary = profiles["https://shop.example.com/account/update"][
        "params"][0]["trust_boundary"]
    assert boundary["source_trust"] == "client_unverified"
    assert boundary["sink"] == "authorization_decision"
    assert db.list_hypotheses(pid, category="client_side_control_reliance")
    assert db.list_hypotheses(pid, category="workflow_state_skip")
    decisions = db.list_reasoning_decisions(pid, kind="boundary_analysis")
    assert decisions
    hyp_total = len(db.list_hypotheses(pid, limit=100))

    second = engine.run()
    assert second["decisions_recorded"] == 0
    assert second["annotated_profiles"] == 0
    assert len(db.list_hypotheses(pid, limit=100)) == hyp_total
    assert db.list_reasoning_decisions(pid, kind="boundary_analysis") \
        == decisions
    db.close()


def test_build_all_includes_flow_hypotheses():
    from scanner.platform.vuln import ResearchAssistant

    db, pid = _db()
    _seed_profiles(db, pid)
    out = ResearchAssistant.for_program(db, pid).build_all()
    assert out["flow_hypotheses"] >= 1
    assert db.list_hypotheses(pid, category="workflow_state_skip")
    db.close()


def test_workflow_module_registered_and_runs():
    from scanner.workflow.workflows import MODULES, deep_assessment

    spec = next((m for m in MODULES if m.name == "deep_assessment"), None)
    assert spec is not None
    assert spec.dependencies == ["research"]

    db, pid = _db()
    _seed_profiles(db, pid)
    ctx = SimpleNamespace(db=db, program_id=pid, cfg_dict={})
    out = asyncio.run(deep_assessment(ctx))
    assert out["profiles"] == 3
    assert out["hypotheses"] >= 1
    assert out["flow_hypotheses"] >= 1
    assert out["requeued"] >= 1
    db.close()


def test_assessment_reasoner_surfaces_deep_assessment():
    from scanner.platform.contracts.reasoning import AssessmentReasoner

    db, pid = _db()
    _seed_profiles(db, pid)

    dry = AssessmentReasoner(db).assess(pid, record=False)
    deep = dry["deep_assessment"]
    assert deep["profiles"] == 3
    assert deep["boundaries"] >= 3
    assert deep["flow_hypotheses"] >= 1
    assert deep["top_boundaries"]
    # Dry run must not persist hypotheses or annotations.
    assert db.list_hypotheses(pid, category="workflow_state_skip") == []

    recorded = AssessmentReasoner(db).assess(pid, record=True)
    assert recorded["deep_assessment"]["annotated_profiles"] >= 1
    assert db.list_hypotheses(pid, category="workflow_state_skip")
    db.close()


def test_cli_deep_assessment_dry_run_and_record(tmp_path):
    from click.testing import CliRunner
    from conftest import make_database

    from scanner.core.db import Database
    from scanner.main import cli

    db_path = str(tmp_path / "deep-cli.db")
    db = make_database(db_path)
    pid = db.create_program("p")
    _seed_profiles(db, pid)
    db.close()

    runner = CliRunner()
    dry = runner.invoke(cli, ["research", "deep-assessment",
                              "--program", str(pid), "--db", db_path])
    assert dry.exit_code == 0, dry.output
    assert "Dry run" in dry.output
    assert "Boundaries:" in dry.output

    out = runner.invoke(cli, ["research", "deep-assessment",
                              "--program", str(pid), "--db", db_path,
                              "--record", "--json"])
    assert out.exit_code == 0, out.output
    data = json.loads(out.output[out.output.index("{"):])
    assert data["profiles"] == 3
    assert data["flow_hypotheses"] >= 1
    assert data["annotated_profiles"] >= 1
    assert data["by_sink"]

    db = Database(db_path)
    assert db.list_hypotheses(pid, category="workflow_state_skip")
    assert db.list_hypotheses(pid, category="client_side_control_reliance")
    db.close()


# ---------------------------------------------------------------------------
# Gap-fill surfaces: verification, DB query, requeue, API, GUI, planner
# ---------------------------------------------------------------------------

def test_flow_verification_is_inferred_only_not_observed():
    profiles = _flow_profiles(
        [{"name": "cart_id", "kind": "identifier", "location": "hidden"}])
    flows = infer_flows(profiles)
    assert flows
    verification = flows[0]["verification"]
    assert verification["status"] == "inferred_only"
    assert verification["basis"] == "shared_identifiers_and_path_structure"
    assert verification["observed_order"] is False
    assert verification["sequence_binding_observed"] is False
    assert "read back persisted state" in verification["required_probe"]

    hyps = flow_hypotheses(profiles)
    assert hyps[0]["verification"] == verification
    assert any("verification: inferred_only" in s
               for s in hyps[0]["signals"])


def test_list_trust_boundaries_derives_and_filters():
    db, pid = _db()
    _seed_profiles(db, pid)
    # No annotation persisted yet: rows are derived on the fly.
    rows = db.list_trust_boundaries(pid)
    role = [r for r in rows if r["parameter"] == "role"]
    assert role and role[0]["sink"] == "authorization_decision"
    assert role[0]["source_trust"] == "client_unverified"
    assert role[0]["risk_points"] >= 40
    assert [r["risk_points"] for r in rows] == sorted(
        (r["risk_points"] for r in rows), reverse=True)

    by_sink = db.list_trust_boundaries(pid, sink="authorization_decision")
    assert by_sink and all(r["sink"] == "authorization_decision"
                           for r in by_sink)
    by_trust = db.list_trust_boundaries(pid,
                                        source_trust="client_unverified")
    assert by_trust and all(r["source_trust"] == "client_unverified"
                            for r in by_trust)
    assert db.list_trust_boundaries(pid, sink="no_such_sink") == []

    # After a recorded run the persisted annotation answers identically.
    DeepAssessmentEngine.for_program(db, pid).run(record=True)
    persisted = db.list_trust_boundaries(pid, sink="authorization_decision")
    assert persisted and persisted[0]["parameter"] == "role"
    db.close()


def test_engine_summary_and_requeue_dedupes():
    db, pid = _db()
    _seed_profiles(db, pid)
    engine = DeepAssessmentEngine.for_program(db, pid)

    dry = engine.summary(record=False)
    assert dry["profiles"] == 3 and dry["requeued"] == 0
    assert dry["boundary_rows"] and dry["flows_detail"]
    assert dry["flows_detail"][0]["verification"]["status"] == \
        "inferred_only"
    assert dry["hypotheses_detail"] == []
    assert db.list_tasks(limit=50, status="queued") == []

    first = engine.run(record=True)
    assert first["requeued"] >= 2
    tasks = [t for t in db.list_tasks(limit=100, status="queued")
             if t["name"] == "crawl_url"]
    urls = set()
    for t in tasks:
        payload = t["payload"]
        if isinstance(payload, str):
            payload = json.loads(payload or "{}")
        urls.add(payload["url"])
        assert payload["reason"] == \
            "deep_assessment classification-aware requeue"
        assert payload["program_id"] == pid
        assert t["queue"] == "crawler"
    assert "https://shop.example.com/account/update" in urls
    assert "https://shop.example.com/shop/pay" in urls
    assert "https://shop.example.com/shop/cart" not in urls

    second = engine.run(record=True)
    assert second["requeued"] == 0
    assert len([t for t in db.list_tasks(limit=100, status="queued")
                if t["name"] == "crawl_url"]) == len(tasks)

    recorded = engine.summary(record=True)
    categories = {h["category"] for h in recorded["hypotheses_detail"]}
    assert categories <= {
        "client_side_control_reliance", "opaque_client_state",
        "canonicalization_boundary", "workflow_state_trust",
        "workflow_state_skip"}
    assert "workflow_state_skip" in categories
    db.close()


def test_downstream_workflow_modules_depend_on_deep_assessment():
    from scanner.workflow.workflows import MODULES

    specs = {m.name: m for m in MODULES}
    assert specs["deep_assessment"].dependencies == ["research"]
    assert specs["role_matrix"].dependencies == \
        ["research", "deep_assessment"]
    assert specs["execute_plans"].dependencies == \
        ["research", "deep_assessment"]


def test_planner_emits_mutation_steps_for_deep_categories():
    profile = _profile(params=[
        {"name": "__VIEWSTATE", "kind": "other", "location": "hidden",
         "value_sample": "A" * 60},
        {"name": "file", "kind": "path", "location": "query",
         "value_sample": "../docs/readme.txt"}])
    categories = {h["category"] for h in generate_hypotheses(profile)}
    assert "opaque_client_state" in categories
    assert "canonicalization_boundary" in categories

    plan = TestPlanner().plan_for_profile(profile)
    by_kind = {(s["engine"], s["kind"]): s for s in plan["steps"]}
    tamper = by_kind[("mutation", "param_value")]
    assert tamper["authorized_required"] is False
    assert "Opaque-state" in tamper["step"]
    encoding = by_kind[("mutation", "encoding_mutation")]
    assert encoding["authorized_required"] is False
    assert "canonicalisation" in encoding["step"]


def _seed_executor_profile(db, pid, url, params):
    db.upsert_endpoint_profile(pid, url, "GET", {
        "classifications": ["web_page"], "params": params,
        "risk": "low", "confidence": 70})


def _mutation_plan(url, kind):
    return {"url": url, "method": "GET", "steps": [{
        "step": f"{kind}", "engine": "mutation", "kind": kind,
        "authorized_required": False, "priority": 50}]}


def test_planner_executor_param_value_and_encoding_mutations_run():
    import httpx

    from scanner.platform.vuln import PlannerExecutor

    db, pid = _db()
    opaque_url = "https://shop.example.com/account/update"
    _seed_executor_profile(db, pid, opaque_url, [{
        "name": "__VIEWSTATE", "kind": "other", "location": "query",
        "value_sample": "ABCDEF"}])
    download_url = "https://shop.example.com/download"
    _seed_executor_profile(db, pid, download_url, [{
        "name": "file", "kind": "path", "location": "query",
        "value_sample": "../docs/readme.txt"}])

    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    executor = PlannerExecutor.for_program(
        db, pid, {"egress_guard": False},
        transport=httpx.MockTransport(handler))

    out = asyncio.run(executor.execute_plan(
        _mutation_plan(opaque_url, "param_value"), authorized=False))
    step = out["steps"][0]
    assert step["status"] == "executed", step
    assert step["detail"]["parameter"] == "__VIEWSTATE"
    # Baseline sends the sample, mutated sends the flipped last char.
    assert any("ABCDEF" in u for u in seen)
    assert any("ABCDE0" in u for u in seen)

    seen.clear()
    out = asyncio.run(executor.execute_plan(
        _mutation_plan(download_url, "encoding_mutation"),
        authorized=False))
    step = out["steps"][0]
    assert step["status"] == "executed", step
    assert step["detail"]["parameter"] == "file"
    # Mutated value reaches the wire percent-encoded (%2e%2e%2f...,
    # itself re-encoded by effective_url's urlencode to %252e...).
    assert any("%252e%252e%252fdocs" in u.lower() for u in seen)

    # No suitable parameter in the stored profile: skipped, not faked.
    out = asyncio.run(executor.execute_plan(
        _mutation_plan(opaque_url, "encoding_mutation"),
        authorized=False))
    assert out["steps"][0]["status"] == "skipped"
    assert "no path-like parameter" in out["steps"][0]["reason"]
    db.close()


def _api_keys(db, admin="da-admin", viewer="da-viewer"):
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


def test_api_deep_assessment_manual_routes_and_gates():
    from scanner.platform.api.api import API

    db, pid = _db()
    _seed_profiles(db, pid)
    auth, admin_key, viewer_key = _api_keys(db)
    api = API(db, auth)
    admin = {"X-API-Key": admin_key}
    viewer = {"X-API-Key": viewer_key}

    status, body = api.handle("GET", "/api/intelligence/deep-assessment",
                              {}, None)
    assert status == 401

    status, body = api.handle(
        "GET", f"/api/intelligence/deep-assessment?program_id={pid}",
        admin, None)
    assert status == 200, body
    assert body["profiles"] == 3 and body["requeued"] == 0
    assert body["boundary_rows"] and body["flows_detail"]
    assert body["flows_detail"][0]["verification"]["status"] == \
        "inferred_only"
    assert body["hypotheses_detail"] == []

    status, _ = api.handle(
        "POST", f"/api/intelligence/deep-assessment?program_id={pid}",
        viewer, {})
    assert status == 403

    status, body = api.handle(
        "POST", f"/api/intelligence/deep-assessment?program_id={pid}",
        admin, {})
    assert status == 200 and body["requeued"] >= 1
    assert body["hypotheses_detail"]
    assert db.list_hypotheses(pid, category="client_side_control_reliance")
    db.close()


def test_api_deep_assessment_fastapi_routes_and_gates():
    from fastapi.testclient import TestClient

    from scanner.platform.api.api import create_app

    db, pid = _db()
    _seed_profiles(db, pid)
    auth, admin_key, viewer_key = _api_keys(db, "fa-admin", "fa-viewer")
    client = TestClient(create_app(db, auth))
    admin = {"X-API-Key": admin_key}
    viewer = {"X-API-Key": viewer_key}
    path = f"/intelligence/deep-assessment?program_id={pid}"

    assert client.get(path).status_code == 401
    resp = client.get(path, headers=admin)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["profiles"] == 3 and body["boundary_rows"]

    assert client.post(path, headers=viewer).status_code == 403
    resp = client.post(path, headers=admin)
    assert resp.status_code == 200, resp.text
    assert resp.json()["hypotheses_detail"]
    assert db.list_hypotheses(pid, category="workflow_state_skip")
    db.close()


def test_gui_workspace_deep_assessment_module_loads():
    from scanner.gui import workspace

    db, pid = _db()
    _seed_profiles(db, pid)
    DeepAssessmentEngine.for_program(db, pid).run(record=True)

    spec = workspace.MODULE_BY_ID.get("deep-assessment")
    assert spec is not None
    assert spec["start"]["modules"] == ["deep_assessment"]

    loaded = workspace.load(db, pid, {}, "deep-assessment")
    assert loaded["cards"]
    subtabs = {s["id"]: s for s in loaded["subtabs"]}
    assert {"boundaries", "hypotheses", "flows"} <= set(subtabs)
    for sub in subtabs.values():
        assert sub["result"]["columns"]
    boundary_rows = subtabs["boundaries"]["result"]["rows"]
    assert any(r["parameter"] == "role" for r in boundary_rows)
    flow_rows = subtabs["flows"]["result"]["rows"]
    assert flow_rows and flow_rows[0]["verification"] == "inferred_only"
    db.close()


# -- observed flow verification + chunked pagination -----------------------


def _flow_engine(db, pid, handler):
    import httpx

    return DeepAssessmentEngine.for_program(
        db, pid, {"egress_guard": False},
        transport=httpx.MockTransport(handler))


def _shop_handler(mode, seen):
    import httpx

    def handler(request):
        seen.append((request.method, request.url.path))
        if request.url.path == "/shop/cart":
            resp = httpx.Response(200, json={"step": "cart"})
            resp.headers["set-cookie"] = "cart_done=1; Path=/"
            return resp
        if request.url.path == "/shop/pay":
            has_cookie = "cart_done=1" in request.headers.get("cookie", "")
            if mode == "enforced" and not has_cookie:
                return httpx.Response(403, json={"error": "prerequisite"})
            if mode == "inconclusive" and not has_cookie:
                return httpx.Response(200, json={"paid": False})
            return httpx.Response(200, json={"paid": True})
        return httpx.Response(404, text="miss")

    return handler


def test_verify_flow_observed_skip_possible():
    db, pid = _db()
    _seed_profiles(db, pid)
    seen: list = []
    engine = _flow_engine(db, pid, _shop_handler("skip", seen))
    flows = infer_flows(db.list_endpoint_profiles(pid, limit=100))
    assert flows
    out = asyncio.run(engine.verify_flow(flows[0], authorized=True))
    ver = out["verification"]
    assert ver["status"] == "observed_skip_possible", out
    assert ver["probe_executed"] is True and ver["observed_order"] is True
    assert ver["full_terminal_status"] == 200
    assert ver["skip_terminal_status"] == 200
    assert ver["terminal_normalized_equal"] is True
    # Full sequence ran (cart -> pay), then terminal-only (pay).
    assert [p for _, p in seen] == ["/shop/cart", "/shop/pay", "/shop/pay"]
    db.close()


def test_verify_flow_observed_sequence_enforced():
    db, pid = _db()
    _seed_profiles(db, pid)
    seen: list = []
    engine = _flow_engine(db, pid, _shop_handler("enforced", seen))
    flows = infer_flows(db.list_endpoint_profiles(pid, limit=100))
    out = asyncio.run(engine.verify_flow(flows[0], authorized=True))
    ver = out["verification"]
    assert ver["status"] == "observed_sequence_enforced", out
    assert ver["full_terminal_status"] == 200
    assert ver["skip_terminal_status"] == 403
    db.close()


def test_verify_flow_inconclusive_when_terminal_differs():
    db, pid = _db()
    _seed_profiles(db, pid)
    engine = _flow_engine(db, pid, _shop_handler("inconclusive", []))
    flows = infer_flows(db.list_endpoint_profiles(pid, limit=100))
    out = asyncio.run(engine.verify_flow(flows[0], authorized=True))
    ver = out["verification"]
    assert ver["status"] == "inconclusive", out
    assert ver["terminal_normalized_equal"] is False
    db.close()


def test_verify_flow_not_executed_without_authorization():
    db, pid = _db()
    _seed_profiles(db, pid)
    seen: list = []
    engine = _flow_engine(db, pid, _shop_handler("skip", seen))
    flows = infer_flows(db.list_endpoint_profiles(pid, limit=100))
    out = asyncio.run(engine.verify_flow(flows[0], authorized=False))
    ver = out["verification"]
    assert ver["status"] == "not_executed"
    assert ver["probe_executed"] is False
    assert "explicit opt-in" in ver["reason"]
    assert seen == []
    db.close()


def test_verify_flows_cli_gate_requires_authorized():
    from click.testing import CliRunner

    from scanner.main import cli

    db, pid = _db()
    _seed_profiles(db, pid)
    result = CliRunner().invoke(
        cli, ["research", "deep-assessment", "--program", str(pid),
              "--db", db.path, "--verify"])
    assert result.exit_code != 0
    assert "--verify requires --authorized" in result.output
    db.close()


def test_chunked_pagination_reports_totals_and_truncation():
    db, pid = _db()
    _seed_profiles(db, pid)
    engine = DeepAssessmentEngine.for_program(db, pid)

    capped = engine.run(record=False, limit=2)
    assert capped["profiles"] == 2
    assert capped["profiles_total"] == 3
    assert capped["profiles_truncated"] is True
    assert capped["limit_applied"] == 2

    full = engine.run(record=False, limit=None)
    assert full["profiles"] == 3 and full["profiles_total"] == 3
    assert full["profiles_truncated"] is False
    assert full["limit_applied"] is None

    # Offset pages are disjoint and cover every profile.
    page1 = db.list_endpoint_profiles(pid, limit=2, offset=0)
    page2 = db.list_endpoint_profiles(pid, limit=2, offset=2)
    ids1 = {p["id"] for p in page1}
    ids2 = {p["id"] for p in page2}
    assert len(ids1) == 2 and len(ids2) == 1 and not (ids1 & ids2)

    # Engine chunk iterator honours a small page size.
    chunked = list(engine._iter_profiles(limit=None, chunk_size=2))
    assert {p["id"] for p in chunked} == ids1 | ids2
    db.close()
