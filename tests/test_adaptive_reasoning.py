"""Tests for the adaptive assessment reasoning engine (Phase 15)."""

import os
import tempfile

from scanner.core.db import SCHEMA_VERSION
from scanner.platform.vuln.adaptive_reasoning import (
    AdaptiveReasoningEngine,
    canonical_adjustment_key,
    stage_for_verdict,
)
from scanner.platform.vuln.application_understanding import profile_endpoint
from scanner.platform.vuln.hypotheses import TestPlanner


def _db(tmp: str | None = None):
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    from conftest import make_database

    path = (tmp or tempfile.mkdtemp()) + "/adaptive.db"
    db = make_database(path)
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _finding(db, pid, url, **over):
    sid = db.record_scan(0, {"total": 1}, "2026-01-01T00:00:00Z",
                         program_id=pid)
    payload = {"subdomain": "app.example.com", "status": "vulnerable",
               "risk": {"severity": "high"}, "title": "IDOR on orders",
               "class": "idor", "target": url, "confidence": "high",
               "evidence": "Cross-account read returned the foreign order "
                           "body with the seeded marker value."}
    payload.update(over)
    return db.record_finding(sid, payload, program_id=pid)


URL = "https://app.example.com/api/orders/41"


def test_schema_and_decision_ledger_roundtrip():
    assert SCHEMA_VERSION == "41"
    db, pid = _db()
    did = db.record_reasoning_decision(
        pid, "prioritization", "hypothesis", "hypothesis:1", "rank:1",
        confidence=88, rationale="evidence", evidence_refs=["mutation:1"],
        alternatives=["hypothesis:2"])
    rows = db.list_reasoning_decisions(pid, kind="prioritization")
    assert len(rows) == 1 and rows[0]["id"] == did
    assert rows[0]["decision"] == "rank:1"
    assert rows[0]["evidence_refs"] == ["mutation:1"]
    assert rows[0]["alternatives"] == ["hypothesis:2"]
    assert db.list_reasoning_decisions(pid, kind="validation_stage") == []
    db.close()


def test_canonical_adjustment_key_mapping():
    assert canonical_adjustment_key(
        "category:authorization_missing") == "authorization_missing"
    assert canonical_adjustment_key(
        "planner:access_control:bola") == "authorization_missing"
    assert canonical_adjustment_key(
        "planner:mutation:strip_auth") == "authentication_enforcement"
    assert canonical_adjustment_key("finding:42") is None
    assert canonical_adjustment_key("monitoring:xss") == "xss"
    assert canonical_adjustment_key("idor") == "idor"
    assert canonical_adjustment_key("") is None


def test_normalized_adjustments_reach_test_planner():
    db, pid = _db()
    # Legacy planner_execution namespace must reach the category lookup.
    db.record_learning(pid, "planner:access_control:bola", "candidate",
                       delta=10, actor="planner")
    db.record_learning(pid, "finding:7", "validated", delta=0)
    engine = AdaptiveReasoningEngine.for_program(db, pid)
    adj = engine.normalized_adjustments()
    assert adj.get("authorization_missing") == 10
    assert "finding:7" not in adj
    profile = {"url": URL, "method": "GET",
               "classifications": ["api", "orders"],
               "params": [{"name": "id", "kind": "identifier"}],
               "auth_required": "yes", "sensitive_data": "likely",
               "authorization_expected": True, "risk": "high"}
    base = TestPlanner().plan_for_profile(profile)
    boosted = TestPlanner().plan_for_profile(profile, adjustments=adj)
    base_bola = next(s["priority"] for s in base["steps"]
                     if s["kind"] == "bola")
    boosted_bola = next(s["priority"] for s in boosted["steps"]
                        if s["kind"] == "bola")
    assert boosted_bola == base_bola + 10
    db.close()


def test_record_outcome_is_idempotent():
    db, pid = _db()
    engine = AdaptiveReasoningEngine.for_program(db, pid)
    first = engine.record_outcome("authorization_missing", "confirmed", 5,
                                  detail="finding:1")
    second = engine.record_outcome("authorization_missing", "confirmed", 5,
                                   detail="finding:1")
    assert first["recorded"] is True
    assert second["recorded"] is False
    assert second["id"] == first["id"]
    assert engine.normalized_adjustments()["authorization_missing"] == 5
    db.close()


def test_stage_for_verdict_table():
    assert stage_for_verdict("false-positive-risk", 90) == "false_positive"
    assert stage_for_verdict("validated", 60, {}) == "validated"
    assert stage_for_verdict(
        "validated", 80, {"has_behavioral_oracle": True}) == "confirmed"
    assert stage_for_verdict("candidate", 60) == "likely"
    assert stage_for_verdict("candidate", 40) == "candidate"
    assert stage_for_verdict(
        "insufficient-evidence", 40,
        {"has_evidence": True}) == "candidate"
    assert stage_for_verdict("insufficient-evidence", 10) == "observation"
    assert stage_for_verdict("not-found", 0) == "observation"


def test_staging_lifecycle_closure_and_prioritization():
    db, pid = _db()
    profile = profile_endpoint(URL)
    db.upsert_endpoint_profile(pid, profile["url"], profile["method"],
                               profile)
    hid = db.add_hypothesis(pid, URL, "authorization_missing",
                            "Objects may not be ownership checked",
                            priority=90)
    db.record_mutation(pid, URL, "strip_auth", "remove credentials",
                       behavior_changed=True)
    db.record_mutation(pid, URL, "swap_identity", "second identity",
                       behavior_changed=True)
    fid = _finding(db, pid, URL)
    engine = AdaptiveReasoningEngine.for_program(db, pid)

    staged = engine.stage_finding(fid)
    assert staged["verdict"] == "validated"
    assert staged["stage"] in {"validated", "confirmed"}
    assert staged["recorded"] is True
    again = engine.stage_finding(fid)
    assert again["recorded"] is False  # idempotent learning

    transitions = engine.transition_hypotheses()
    row = next(h for h in db.list_hypotheses(pid) if h["id"] == hid)
    assert row["status"] in {"validated", "confirmed"}
    assert any(t["hypothesis_id"] == hid for t in transitions)
    ledger = db.list_reasoning_decisions(pid, kind="hypothesis_transition")
    assert ledger and "mutation:" in str(ledger[0]["evidence_refs"])

    rid = db.add_recommendation(pid, "finding_revalidation",
                                f"finding:{fid}", "review evidence",
                                priority=70)
    closed = engine.close_recommendations()
    assert any(c["recommendation_id"] == rid and c["to"] == "closed"
               for c in closed)

    ranked = engine.prioritize(limit=10)
    assert ranked["ranked"]
    # The confirmed hypothesis is correctly excluded from next actions.
    assert any(r["subject_ref"] == f"hypothesis:{hid}"
               and "terminal" in r["reason"]
               for r in ranked["alternatives_rejected"])
    # A still-open hypothesis on the same endpoint keeps its correlated
    # evidence factor.
    hid2 = db.add_hypothesis(pid, URL, "csrf", "no token", priority=60)
    ranked2 = engine.prioritize(limit=10)
    hyp_item = [i for i in ranked2["ranked"]
                if i["kind"] == "hypothesis"
                and i.get("hypothesis_id") == hid2
                and "correlated evidence"
                in [f["factor"] for f in i["factors"]]]
    assert hyp_item, ranked2["ranked"]
    assert db.list_reasoning_decisions(pid, kind="prioritization")
    db.close()


def test_run_cycle_second_run_is_stable():
    db, pid = _db()
    profile = profile_endpoint(URL)
    db.upsert_endpoint_profile(pid, profile["url"], profile["method"],
                               profile)
    db.add_hypothesis(pid, URL, "authorization_missing", "objects", priority=90)
    db.record_mutation(pid, URL, "strip_auth", "x", behavior_changed=True)
    _finding(db, pid, URL)
    engine = AdaptiveReasoningEngine.for_program(db, pid)
    first = engine.run_cycle(record=True)
    assert first["ranked"] and first["narrative"]
    learning_after_first = len(db.list_learning(pid, limit=5000))
    class_rows_first = [r for r in db.list_learning(pid, limit=5000)
                        if r["subject"] == "idor"]
    second = engine.run_cycle(record=True)
    assert second["transitions"] == [] or all(
        t["to"] == t["from"] for t in second["transitions"])
    # No re-accumulation of the same verdict/class outcome.
    assert [r for r in db.list_learning(pid, limit=5000)
            if r["subject"] == "idor"] == class_rows_first
    assert len(db.list_learning(pid, limit=5000)) \
        >= learning_after_first  # ledger may grow, class delta must not
    db.close()


def test_negative_history_rejects_hypothesis_without_oracle():
    db, pid = _db()
    hid = db.add_hypothesis(pid, URL, "csrf", "no token", priority=74)
    engine = AdaptiveReasoningEngine.for_program(db, pid)
    engine.record_outcome("csrf", "denied", -5, detail="analyst:no-token")
    transitions = engine.transition_hypotheses()
    row = next(h for h in db.list_hypotheses(pid) if h["id"] == hid)
    assert row["status"] == "rejected"
    assert any(t["hypothesis_id"] == hid for t in transitions)
    db.close()


def test_chain_orders_prerequisites_before_business_logic():
    db, pid = _db()
    url = "https://app.example.com/api/checkout/pay"
    for cat, prio in (("business_logic_price_tamper", 85),
                      ("information_disclosure", 52),
                      ("injection_surface", 64),
                      ("authentication_enforcement", 82)):
        db.add_hypothesis(pid, url, cat, cat, priority=prio)
    engine = AdaptiveReasoningEngine.for_program(db, pid)
    out = engine.chain_for_url(url)
    cats = [c["category"] for c in out["chain"]]
    assert cats[0] == "authentication_enforcement"
    assert cats[-1] == "information_disclosure"
    assert cats.index("injection_surface") < cats.index(
        "business_logic_price_tamper")
    ranks = [c["stage_rank"] for c in out["chain"]]
    assert ranks == sorted(ranks)
    assert out["links"]
    db.close()


def test_workflow_module_registered_after_research():
    from scanner.workflow.workflows import MODULES

    names = {m.name: m for m in MODULES}
    assert "adaptive" in names
    assert "research" in names["adaptive"].dependencies
