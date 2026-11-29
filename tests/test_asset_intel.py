import asyncio
import json
import tempfile

from scanner.core.db import Database, SCHEMA_VERSION
from scanner.platform.asset_intel import AssetIntelligenceEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/assets.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _seed(db, pid):
    db.upsert_target(pid, "api.admin.example.com", "subdomain")
    db.record_dns("api.admin.example.com", "CNAME", "api.admin.example.com",
                  "target.cloudflare.net")
    db.record_dns("api.admin.example.com", "A", "api.admin.example.com",
                  "1.2.3.4")
    db.record_cert("api.admin.example.com", "serial", "api.admin.example.com",
                   "Cloudflare TLS Issuer", ["api.admin.example.com"],
                   "2026-01-01", "2027-01-01", "sha")
    db.record_tech("api.admin.example.com", "React", "frontend", "18.0")
    db.upsert_ip("1.2.3.4", "", "", "aws", "cloudflare")


def test_schema_version():
    assert SCHEMA_VERSION == "18"


def test_asset_enrichment_criticality_cloud_and_relations():
    db, pid = _db()
    _seed(db, pid)
    engine = AssetIntelligenceEngine.for_program(db, pid)
    out = asyncio.run(engine.enrich("example.com"))
    assert out["assets"] >= 2
    asset = db.get_target(pid, "api.admin.example.com")
    assert asset["criticality"] >= 60
    assert asset["metadata"]["cloud"] == "cloudflare"
    assert asset["metadata"]["asset_type"] == "api"
    tags = {t["tag"] for t in db.list_asset_tags(pid)}
    assert "cloud:cloudflare" in tags and "tech:react" in tags
    relations = db.list_relations(pid, asset_value="api.admin.example.com")
    assert any(r["relation"] == "cname" for r in relations)
    assert any(r["relation"] == "ip" for r in relations)
    assert db.list_asset_history(pid, "api.admin.example.com")
    db.close()


def test_relation_dedupe_on_second_enrich():
    db, pid = _db()
    _seed(db, pid)
    engine = AssetIntelligenceEngine.for_program(db, pid)
    asyncio.run(engine.enrich("example.com"))
    first = len(db.list_relations(pid))
    asyncio.run(engine.enrich("example.com"))
    assert len(db.list_relations(pid)) == first
    db.close()


def test_cloud_inference_from_cname_and_cert():
    db, pid = _db()
    db.upsert_target(pid, "app.example.com", "subdomain")
    db.record_dns("app.example.com", "CNAME", "app.example.com",
                  "app.azure.net")
    db.record_cert("app.example.com", "s", "app.example.com", "Azure",
                   [], "2026-01-01", "2027-01-01")
    engine = AssetIntelligenceEngine.for_program(db, pid)
    asyncio.run(engine.enrich("example.com"))
    meta = db.get_target(pid, "app.example.com")["metadata"]
    assert meta["cloud"] == "azure"
    assert meta["cdn"] == "azure"
    db.close()


def test_asset_export_json_and_csv():
    db, pid = _db()
    _seed(db, pid)
    engine = AssetIntelligenceEngine.for_program(db, pid)
    asyncio.run(engine.enrich("example.com"))
    graph = json.loads(engine.export_graph("json"))
    assert graph["assets"]
    csv_text = engine.export_graph("csv")
    assert "asset,type,criticality" in csv_text
    db.close()


def test_manual_tag_criticality_and_history():
    db, pid = _db()
    db.upsert_target(pid, "admin.example.com", "subdomain")
    db.add_asset_tag(pid, "admin.example.com", "manual", "tester")
    db.update_target(pid, "admin.example.com", criticality=88,
                     owner="team", status="active")
    assert db.get_target(pid, "admin.example.com")["criticality"] == 88
    assert db.list_asset_tags(pid)[0]["tag"] == "manual"
    assert db.list_asset_history(pid)[0]["event"] == "asset_updated"
    db.close()