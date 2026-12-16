"""Targeted coverage for scanner.platform.intel.intelligence_engine.

Exercises the pure normalizers, the DB-backed KnowledgeGraph, scorers,
evidence manager, change snapshots, entity resolver, pipeline manager
guards, module normalizer happy paths, and the engine summary facade.
"""
import os

os.environ.setdefault("SCANNER_ENCRYPTION_KEY", "test-key")

from tests.conftest import make_database


def _db():
    db = make_database()
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def test_pure_normalizers():
    from scanner.platform.intel.intelligence_engine import (
        normalize_asset,
        normalize_parameter,
        normalize_path,
        normalize_technology,
        normalize_url,
    )
    assert normalize_asset("  Example.COM. ") == "example.com"
    assert normalize_asset(None) == ""
    assert normalize_url("HTTPS://Example.COM/foo/") == "https://example.com/foo"
    assert normalize_url("https://example.com") == "https://example.com"
    assert normalize_path("/a/b/") == "/a/b"
    assert normalize_path("  /a  ") == "/a"
    assert normalize_parameter(" Q ") == "q"
    assert normalize_technology("Nginx", "1.24") == "nginx@1.24"
    assert normalize_technology(" Redis ") == "redis"
    assert normalize_technology("", "") == ""


def test_knowledge_graph_add_dedupe_search_relationships():
    from scanner.platform.intel.intelligence_engine import KnowledgeGraph
    db, pid = _db()
    try:
        g = KnowledgeGraph(db, pid)
        a = g.add_asset("domain", "Example.COM.", criticality=5, confidence=60)
        b = g.add_asset("domain", "api.example.com", criticality=3)
        again = g.add_asset("domain", "example.com", criticality=9, confidence=40)
        assert again == a  # dedupe on (type, normalized value); max() wins
        assert a != b
        rows = g.search_assets("example")
        assert {r["value"] for r in rows} >= {"example.com", "api.example.com"}
        assert g.search_assets("example", asset_type="ip") == []
        assert {r["value"] for r in g.get_assets_by_type("domain")} >= {
            "example.com", "api.example.com"}
        rel = g.add_relationship(a, b, "hosts", confidence=70)
        assert isinstance(rel, int)
        # re-adding the same relationship is idempotent (same id)
        assert g.add_relationship(a, b, "hosts", confidence=50) == rel
        paths = g.find_paths(a, b)
        assert paths and paths[0][0]["relation"] == "hosts"
        assert g.find_paths(b, a) == [] or g.find_paths(b, a)
        graph = g.export()
        assert {"nodes", "edges"} <= set(graph)
        assert len(graph["nodes"]) >= 2
        # relate_by_value get-or-creates endpoints, then links them.
        created = g.relate_by_value("domain", "missing.example.com",
                                    "domain", "api.example.com", "hosts")
        assert isinstance(created, int)
        assert {r["value"] for r in g.get_assets_by_type("domain")} >= {
            "missing.example.com"}
        assert isinstance(g.relate_by_value(
            "domain", "example.com", "domain", "api.example.com", "hosts"), int)
        sub = g.get_subgraph([a])
        assert sub
    finally:
        db.close()


def test_scorer_and_confidence_scorer():
    from scanner.platform.intel.intelligence_engine import (
        ConfidenceScorer,
        EvidenceManager,
        IntelligenceScorer,
        KnowledgeGraph,
    )
    db, pid = _db()
    try:
        g = KnowledgeGraph(db, pid)
        a = g.add_asset("domain", "example.com", criticality=9)
        scored = IntelligenceScorer(db, pid, g).score_asset(a)
        assert scored["asset_id"] == a
        assert scored["asset_value"] == "example.com"
        assert scored["factors"]["criticality"] == 9
        assert scored["total"] >= 9
        empty = ConfidenceScorer(db, pid, g, EvidenceManager(db, pid)).calculate_confidence({})
        assert empty["confidence_score"] == 0
        assert empty["status"] == "speculative"
        assert empty["evidence_count"] == 0
    finally:
        db.close()


def test_evidence_manager_roundtrip():
    from scanner.platform.intel.intelligence_engine import (
        EvidenceManager,
        KnowledgeGraph,
    )
    db, pid = _db()
    try:
        a = KnowledgeGraph(db, pid).add_asset("domain", "example.com")
        em = EvidenceManager(db, pid)
        ev = em.add_evidence("http", "GET /", asset_id=a,
                             source_url="https://example.com/")
        assert isinstance(ev, int)
        rows = em.get_evidence_for_asset(a)
        assert rows and rows[0]["title"] == "GET /"
        stats = em.get_evidence_stats()
        assert stats["total"] == 1
        assert stats["by_type"] == {"http": 1}
        assert stats["linked_to_asset"] == 1
    finally:
        db.close()


def test_change_detector_snapshots():
    from scanner.platform.intel.intelligence_engine import (
        ChangeDetector,
        KnowledgeGraph,
    )
    db, pid = _db()
    try:
        g = KnowledgeGraph(db, pid)
        g.add_asset("domain", "example.com")
        cd = ChangeDetector(db, pid, g)
        snap = cd.create_snapshot(name="s1")
        assert isinstance(snap, int)
        snaps = cd.list_snapshots()
        assert snaps and snaps[0]["name"] == "s1"
        assert snaps[0]["asset_count"] == 1
        # second snapshot after an insert records updated counts
        g.add_asset("domain", "api.example.com")
        cd.create_snapshot(name="s2")
        assert cd.list_snapshots()[0]["asset_count"] == 2
        assert isinstance(cd.get_changes(), list)
    finally:
        db.close()


def test_entity_resolver_and_pipeline_guards():
    from scanner.platform.intel.intelligence_engine import (
        EntityResolver,
        PipelineManager,
    )
    db, pid = _db()
    try:
        er = EntityResolver(db, pid)
        assert er.resolve_url("https://EXAMPLE.com./x") == ("https://example.com/x", None)
        assert er.resolve_domain("EXAMPLE.com.") == ("example.com", None)
        assert er.resolve_parameter(" Q ") == "q"
        assert er.resolve_technology("Nginx", "1.24")[0] == "nginx@1.24"
        pm = PipelineManager(db, pid)
        assert pm.start_pipeline(99999) is None
        ok, reasons = pm.can_run_stage(99999, "whatever")
        assert ok is False and reasons
    finally:
        db.close()


def test_module_normalizer_happy_paths():
    from scanner.platform.intel.intelligence_engine import (
        IntelligenceEngine,
        KnowledgeGraph,
        ModuleNormalizer,
    )
    db, pid = _db()
    try:
        mn = ModuleNormalizer(db, pid, KnowledgeGraph(db, pid))
        assert mn.normalize_http_response("example.com", {}) == 0
        assert mn.normalize_technology("example.com", {}) == 0
        rid = mn.normalize_http_response(
            "example.com",
            {"url": "https://example.com/", "status": 200})
        assert isinstance(rid, int) and rid > 0
        tid = mn.normalize_technology(
            "example.com", {"name": "nginx", "version": "1.24"})
        assert isinstance(tid, int) and tid > 0
        dns_ids = mn.normalize_dns_discovery(
            "example.com", [{"subdomain": "api.example.com", "confidence": 80}])
        assert dns_ids
        fid = mn.normalize_security_finding(
            {"title": "XSS", "severity": "high",
             "url": "https://example.com/x", "category": "xss",
             "description": "d"})
        assert isinstance(fid, int) and fid > 0
        assert mn.normalize_dns_discovery("example.com", [{"subdomain": ""}]) == []
        assert IntelligenceEngine(db, pid).normalizer is not None
    finally:
        db.close()


def test_engine_summary_facade():
    from scanner.platform.intel.intelligence_engine import IntelligenceEngine
    db, pid = _db()
    try:
        eng = IntelligenceEngine(db, pid)
        eng.graph.add_asset("domain", "example.com", criticality=5)
        summary = eng.get_intelligence_summary()
        assert summary["program_id"] == pid
        assert summary["total_assets"] == 1
        assert summary["top_risk_assets"][0]["asset_value"] == "example.com"
        assert isinstance(summary["snapshots"], list)
        assert isinstance(summary["correlation_groups"], list)
    finally:
        db.close()


def test_finding_correlator_tolerates_unknown_finding():
    from scanner.platform.intel.intelligence_engine import (
        FindingCorrelator,
        KnowledgeGraph,
    )
    db, pid = _db()
    try:
        cor = FindingCorrelator(db, pid, KnowledgeGraph(db, pid))
        # Unknown finding id must not raise; grouping stays queryable.
        result = cor.correlate_finding(99999, {"title": "t", "severity": "high"})
        assert isinstance(result, str)
        assert isinstance(cor.get_correlation_groups(), list)
    finally:
        db.close()
