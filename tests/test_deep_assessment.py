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
