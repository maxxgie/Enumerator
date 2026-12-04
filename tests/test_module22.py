import tempfile

from scanner.core.db import Database
from scanner.core.scope import ScopeError
from scanner.platform.intel.intelligence import IntelStore, normalize_asset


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
    from scanner.platform.intel.intelligence import detect_technologies, save_report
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


def test_applications_pdf_and_queued_collection():
    import asyncio

    from scanner.platform.intel.intelligence import render_report
    db, pid = _setup()
    db.record_intel(pid, "app.example.com", "application", "manual", 90,
                    {"name": "Customer Portal", "version": "2.1"})
    apps = db.list_applications(pid)
    assert apps[0]["name"] == "Customer Portal"
    report = {"program_id": pid, "generated_at": "now", "scores": [],
              "relations": [], "timeline": [], "graph": {"nodes": [], "edges": []}}
    pdf = render_report(report, "pdf")
    assert isinstance(pdf, bytes) and pdf.startswith(b"%PDF")
    store = IntelStore.for_program(db, pid)

    async def fake_collect(target, do_http=True, external=False, sources=None):
        return {"target": target, "dns": 0, "cert": False, "tech": 0}

    store.collect_target = fake_collect
    out = asyncio.run(store.collect_target_queued("www.example.com"))
    assert out["processed"] == 1 and out["failed"] == 0
    db.close()


def test_external_intelligence_opt_in(monkeypatch):
    db, pid = _setup()
    store = IntelStore.for_program(db, pid)
    from scanner.platform.intel.intel import Intel

    def fake_enumerate(self, host, sources=None):
        return {"crtsh": {"source": "crtsh", "available": True,
                          "subdomains": ["api.example.com"]}}

    monkeypatch.setattr(Intel, "enumerate", fake_enumerate)
    assert store.collect_external("example.com") == 1
    assert db.list_intel(pid, asset_value="example.com", kind="external_crtsh")
    assert any(t["value"] == "api.example.com"
               for t in db.list_targets(pid))
    db.close()


def test_organization_link():
    db = Database(tempfile.mkdtemp() + "/o.db")
    oid = db.create_organization("acme", "acme.test")
    pid = db.create_program("p", org_id=oid)
    assert db.get_program(pid)["org_id"] == oid
    assert db.list_organizations()[0]["name"] == "acme"
    db.close()