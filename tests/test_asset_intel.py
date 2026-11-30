import asyncio
import json
import tempfile
from datetime import datetime, timedelta, timezone

from scanner.core.db import Database, SCHEMA_VERSION
from scanner.platform.asset_intel import (
    AssetIntelligenceEngine, parse_certificate_pem)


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
    assert SCHEMA_VERSION == "30"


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


def test_relation_dedupe_at_database_layer():
    db, pid = _db()
    db.upsert_target(pid, "a.example.com", "subdomain")
    db.upsert_target(pid, "b.example.com", "subdomain")
    first = db.relate(pid, "host", "a.example.com", "host",
                      "b.example.com", "depends_on", 80)
    second = db.relate(pid, "host", "a.example.com", "host",
                       "b.example.com", "depends_on", 80)
    assert first == second
    assert len(db.list_relations(pid)) == 1
    rel = db.list_relations(pid)[0]
    assert rel["src_id"] and rel["dst_id"]
    db.close()


def test_scan_results_ingest_to_assets_and_relations():
    db, pid = _db()
    engine = AssetIntelligenceEngine.for_program(db, pid)
    out = engine.ingest_results("example.com", [
        {"subdomain": "api.example.com", "status": "vulnerable",
         "matched_service": "acme", "final_target": "x.example.net"},
        {"subdomain": "www.example.com", "status": "safe"},
    ])
    assert out["ingested"] == 2
    assert db.get_target(pid, "api.example.com")["type"] == "subdomain"
    assert db.list_asset_history(pid, "api.example.com")
    db.relate(pid, "host", "api.example.com", "host",
              "x.example.net", "cname", 80)
    assert db.list_relations(pid, asset_value="api.example.com")
    db.close()


def test_certificate_pem_parsing_and_evidence_export():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    db, pid = _db()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "api.example.com")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName("api.example.com")]), critical=False)
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    parsed = parse_certificate_pem(pem)
    assert parsed["subject"]
    assert parsed["sans"] == ["api.example.com"]
    db.upsert_target(pid, "api.example.com", "subdomain")
    db.record_dns("api.example.com", "A", "api.example.com", "1.2.3.4")
    db.record_cert("api.example.com", parsed["serial"], parsed["subject"],
                   parsed["issuer"], parsed["sans"],
                   parsed["not_before"], parsed["not_after"],
                   parsed["sha256"], pem=pem)
    engine = AssetIntelligenceEngine.for_program(db, pid)
    out = engine.evidence("api.example.com", tempfile.mkdtemp())
    assert out["snapshot"] and out["certificate_pem"]
    assert "BEGIN CERTIFICATE" in open(
        out["certificate_pem"], encoding="utf-8").read()
    diff = engine.dns_zone_diff("api.example.com")
    assert diff["current"]
    db.close()


def test_asset_api_id_routes_and_filters():
    from sqlalchemy import select
    from scanner.core.db import User
    from scanner.platform.api import API
    from scanner.platform.auth import Auth

    db, pid = _db()
    db.upsert_target(pid, "api.admin.example.com", "api")
    db.add_asset_tag(pid, "api.admin.example.com", "admin", "test")
    db.update_target(pid, "api.admin.example.com", criticality=90)
    auth = Auth(db)
    auth.create_user("assets", "assets@example.com", "Str0ng!Passw0rd",
                     role="viewer")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "assets")).scalar_one()
    api = API(db, auth)
    code, payload = api.handle(
        "GET", "/api/assets?program_id=%d&tag=admin&min_criticality=80" % pid,
        {"X-API-Key": key}, None)
    assert code == 200 and len(payload["assets"]) == 1
    asset_id = payload["assets"][0]["id"]
    code, payload = api.handle(
        "GET", "/api/assets/%d/relations?program_id=%d" % (asset_id, pid),
        {"X-API-Key": key}, None)
    assert code == 200 and payload["relations"] == []
    code, payload = api.handle(
        "GET", "/api/assets/%d/history?program_id=%d" % (asset_id, pid),
        {"X-API-Key": key}, None)
    assert code == 200 and payload["history"]
    db.close()


def test_asset_cli_evidence_and_report_pages():
    from click.testing import CliRunner
    from scanner.main import cli
    from scanner.reporting.report import Report

    db, pid = _db()
    db.upsert_target(pid, "admin.example.com", "subdomain")
    db.add_asset_tag(pid, "admin.example.com", "admin", "test")
    db.update_target(pid, "admin.example.com", criticality=77)
    runner = CliRunner()
    out_dir = tempfile.mkdtemp()
    result = runner.invoke(cli, [
        "asset", "evidence", "--program", str(pid),
        "--value", "admin.example.com", "--out-dir", out_dir,
        "--db", db.path])
    assert result.exit_code == 0, result.output
    paths = Report(tempfile.mkdtemp()).save_asset_report(db, pid)
    assert paths["json"] and paths["markdown"] and paths["html"]
    db.close()