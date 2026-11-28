import tempfile

from scanner.core.db import Database
from scanner.core.scope import ScopeError
from scanner.platform.intelligence import IntelStore, normalize_asset


def _setup():
    db = Database(tempfile.mkdtemp() + "/i.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def test_ingest_scan_builds_relations_and_scores():
    db, pid = _setup()
    store = IntelStore.for_program(db, pid)
    results = [{
        "subdomain": "api.example.com",
        "cname_chain": ["api.example.com", "lb.aws"],
        "final_target": "lb.aws",
        "matched_service": "AWS ELB",
        "confidence": 80,
        "http_status": 200,
    }]
    out = store.ingest_scan("example.com", results)
    assert out["assets"] == 1
    graph = store.graph()
    assert any(e["relation"] == "cname" for e in graph["edges"])
    scored = store.score("api.example.com")
    assert scored["total"] > 0
    assert any("keyword:api" in r for r in scored["reasons"])
    assert db.list_scores(pid)[0]["asset_value"] == "api.example.com"
    db.close()


def test_out_of_scope_intelligence_rejected():
    db, pid = _setup()
    store = IntelStore.for_program(db, pid)
    try:
        store.record("evil.org", "subdomain", {})
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass
    db.close()


def test_dns_cert_tech_and_changes():
    db, pid = _setup()
    store = IntelStore.for_program(db, pid)
    store.record_dns("www.example.com", [{"type": "A", "value": "1.2.3.4"}])
    store.record_cert("www.example.com", {"serial": "1", "sans": ["www.example.com"]})
    store.record_tech("www.example.com", {"name": "nginx", "category": "server"})
    assert db.list_dns("www.example.com")[0]["value"] == "1.2.3.4"
    assert db.list_certs("www.example.com")[0]["sans"] == ["www.example.com"]
    assert db.list_tech("www.example.com")[0]["name"] == "nginx"
    assert store.changes()
    db.close()


def test_normalize():
    assert normalize_asset("WWW.Example.COM.") == "www.example.com"


def test_tech_detection_and_report_formats():
    from scanner.platform.intelligence import detect_technologies, save_report
    hits = detect_technologies({"Server": "nginx", "X-Powered-By": "PHP/8.2"},
                               "<title>Hi</title>")
    names = {h["name"] for h in hits}
    assert "Nginx" in names and "PHP" in names
    report = {"program_id": 1, "generated_at": "now", "scores": [],
              "relations": [], "timeline": [], "graph": {"nodes": [], "edges": []}}
    import tempfile
    d = tempfile.mkdtemp()
    for fmt in ("json", "md", "html"):
        p = save_report(report, f"{d}/r.{fmt}", fmt)
        assert p.endswith(fmt)
    db = Database(tempfile.mkdtemp() + "/d.db")
    pid = db.create_program("p")
    a = db.record_intel(pid, "x.example.com", "dns", "manual", 50, {"a": 1})
    b = db.record_intel(pid, "x.example.com", "dns", "manual", 50, {"a": 1})
    assert a == b
    db.close()


def test_organization_link():
    db = Database(tempfile.mkdtemp() + "/o.db")
    oid = db.create_organization("acme", "acme.test")
    pid = db.create_program("p", org_id=oid)
    assert db.get_program(pid)["org_id"] == oid
    assert db.list_organizations()[0]["name"] == "acme"
    db.close()