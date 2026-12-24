"""CLI/GUI consistency for new engine results and engine settings."""

from __future__ import annotations

import json

import yaml
from click.testing import CliRunner
from fastapi.testclient import TestClient

from scanner.cli.operations import findings, historical, parameters
from scanner.engine_ecosystem.cli import engine_group
from scanner.engine_ecosystem.settings import engine_settings
from scanner.engine_ecosystem.catalog import catalog_entry
from scanner.gui.workspace import load as load_workspace
from scanner.main import network, recon

PASSWORD = "Password12345!"


def _write_config(path) -> None:
    path.write_text(
        f"settings:\n  audit_log: {path.parent / 'audit.jsonl'}\n",
        encoding="utf-8",
    )


def _run(group, args):
    return CliRunner().invoke(group, args)


def test_cli_and_gui_engine_settings_share_schema(tmp_path):
    cfg_path = tmp_path / "config.yaml"
    _write_config(cfg_path)

    r = _run(engine_group, [
        "config", "amass",
        "--set", "amass_max_results=123",
        "--set", "amass_passive=false",
        "--config", str(cfg_path),
    ])
    assert r.exit_code == 0, r.output
    disk = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    assert disk["engines"]["amass"]["amass_max_results"] == 123
    assert disk["engines"]["amass"]["amass_passive"] is False

    r = _run(engine_group, ["config", "amass", "--config", str(cfg_path),
                            "--json"])
    assert r.exit_code == 0, r.output
    payload = json.loads(r.output)
    assert payload["values"]["amass_max_results"] == 123
    assert "amass_max_results" in payload["config_keys"]

    bad = _run(engine_group, ["config", "amass", "--set", "no_such_key=1",
                              "--config", str(cfg_path)])
    assert bad.exit_code != 0
    assert "unknown config key" in bad.output

    from scanner.gui_server import create_gui_app

    app = create_gui_app(
        db_path=str(tmp_path / "gui.db"),
        config_path=str(cfg_path),
        dist_dir=str(tmp_path / "dist"),
    )
    with TestClient(app) as client:
        setup = client.post("/api/gui/setup", json={
            "username": "admin", "email": "admin@localhost",
            "password": PASSWORD,
        })
        assert setup.status_code == 200, setup.text
        r = client.get("/api/gui/engines/amass/config")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "ok"
        assert body["values"]["amass_max_results"] == 123
        assert "amass_max_results" in body["config_keys"]

        r = client.post("/api/gui/engines/amass/config",
                        json={"values": {"amass_max_results": 456}})
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "ok"
        assert r.json()["values"]["amass_max_results"] == 456

    # CLI sees the GUI write through the same config path.
    r = _run(engine_group, ["config", "amass", "--config", str(cfg_path),
                            "--json"])
    assert json.loads(r.output)["values"]["amass_max_results"] == 456
    settings = engine_settings(catalog_entry("amass"), cfg_path)
    assert settings["values"]["amass_max_results"] == 456


def test_adapter_config_keys_are_all_in_catalog_schema():
    adapter_keys = {
        "amass": ("amass_passive", "amass_max_depth", "amass_max_results",
                  "amass_timeout_seconds", "amass_wordlist"),
        "assetfinder": ("assetfinder_subs_only",
                        "assetfinder_timeout_seconds"),
        "ffuf": ("ffuf_rate_limit", "ffuf_threads", "ffuf_timeout_seconds",
                 "ffuf_wordlist"),
        "gau": ("gau_max_urls", "gau_threads", "gau_timeout_seconds"),
        "massdns": ("massdns_resolvers", "massdns_timeout_seconds"),
        "nmap": ("nmap_scripts", "nmap_service_detection",
                 "nmap_timeout_seconds", "nmap_top_ports"),
        "nuclei": ("nuclei_concurrency", "nuclei_rate_limit",
                   "nuclei_templates", "nuclei_severity",
                   "nuclei_timeout_seconds"),
        "waybackurls": ("waybackurls_timeout_seconds",),
    }
    for engine_id, used in adapter_keys.items():
        entry = catalog_entry(engine_id)
        assert entry is not None
        allowed = set(entry.default_config) | set(entry.optional_config_keys)
        missing = sorted((set(used) | {f"{engine_id}_binary"}) - allowed)
        assert not missing, f"{engine_id}: catalog schema missing {missing}"


def test_cli_exposes_new_engine_result_filters(fresh_db, program_id):
    db_path = fresh_db.path
    db = fresh_db
    db.add_web_url(program_id, "https://sub.example.com/old?p=1",
                   source="gau")
    db.add_web_url(program_id, "https://sub.example.com/admin?x=1",
                   source="ffuf")
    db.record_web_parameter(program_id, "sub.example.com",
                            "https://sub.example.com/old?p=1", "GET", "p",
                            source="gau")
    db.record_web_parameter(program_id, "sub.example.com",
                            "https://sub.example.com/admin?x=1", "GET", "x",
                            source="ffuf")
    db.record_network_service(
        program_id=program_id, asset_value="app.example.com", ip="1.2.3.4",
        port=80, protocol="tcp", service="http", version="nginx",
        category="web", risk_level="informational", confidence=90,
        source="nmap",
    )
    source_id = db.create_recon_source(program_id, "nuclei",
                                       "https://app.example.com")
    db.record_recon_result(source_id, "app.example.com", confidence=0.9,
                           raw={"template_id": "exposed-panel"})
    db.finish_recon_source(source_id, "completed", 1)

    r = _run(historical, ["urls", "--program", str(program_id),
                          "--source", "gau", "--db", db_path])
    assert r.exit_code == 0, r.output
    assert "https://sub.example.com/old?p=1" in r.output
    assert "ffuf" not in r.output

    r = _run(parameters, ["raw", "--program", str(program_id),
                          "--source", "ffuf", "--db", db_path])
    assert r.exit_code == 0, r.output
    assert "https://sub.example.com/admin?x=1" in r.output
    assert "old?p=1" not in r.output

    r = _run(network, ["services", "--program", str(program_id),
                       "--source", "nmap", "--db", db_path])
    assert r.exit_code == 0, r.output
    assert "app.example.com" in r.output
    assert "nmap" in r.output

    r = _run(recon, ["sources", "--program", str(program_id),
                     "--kind", "nuclei", "--db", db_path])
    assert r.exit_code == 0, r.output
    assert "nuclei" in r.output

    r = _run(recon, ["results", "--program", str(program_id),
                     "--kind", "nuclei", "--search", "exposed-panel",
                     "--db", db_path])
    assert r.exit_code == 0, r.output
    assert "app.example.com" in r.output
    assert "nuclei" in r.output


def test_cli_findings_accepts_nuclei_service(fresh_db, program_id):
    db = fresh_db
    scan_id = db.record_scan(
        domain_id=0, summary={"total": 1, "confirmed": 1, "manual": 0,
                              "elapsed": 0},
        started_at="2026-01-01T00:00:00+00:00", program_id=program_id,
    )
    finding_id = db.record_finding(scan_id, {
        "title": "Exposed panel", "class": "nuclei",
        "service": "nuclei", "target": "https://app.example.com",
        "subdomain": "app.example.com", "severity": "high",
        "confidence": 90, "status": "new",
        "evidence": "template exposed-panel",
    }, program_id=program_id)
    run_id = db.create_security_run("nuclei", program_id,
                                    root="example.com", asset="")
    db.add_security_finding(
        run_id, "Exposed panel", "app.example.com",
        "Nuclei template matched", "high", 90,
        "https://app.example.com", None, "", "", "", [], finding_id,
    )

    r = _run(findings, ["list", "--program", str(program_id),
                        "--service", "nuclei", "--db", db.path])
    assert r.exit_code == 0, r.output
    assert "app.example.com" in r.output

    # GUI workspace exposes and filters nuclei findings and evidence by source.
    security = load_workspace(db, program_id, {}, "security")
    tabs = {t["id"]: t["result"] for t in security["subtabs"]}
    assert ["source", "Source"] in tabs["findings"]["columns"]
    assert any(f.get("source") == "nuclei" and f.get("title") == "Exposed panel"
               for f in tabs["findings"]["rows"])
    filtered = load_workspace(db, program_id, {}, "security", "nuclei")
    filtered_tabs = {t["id"]: t["result"] for t in filtered["subtabs"]}
    assert any(f.get("title") == "Exposed panel"
               for f in filtered_tabs["findings"]["rows"])

    # DNS and historical tables expose a Source column and backend filter.
    db.cache_dns("a.example.com", "A", "1.2.3.4", source="massdns")
    source_id = db.create_recon_source(program_id, "massdns",
                                       "a.example.com")
    db.record_recon_result(source_id, "a.example.com", confidence=0.8,
                           raw={"kind": "massdns",
                                "a_records": ["1.2.3.4"]})
    dns = load_workspace(db, program_id, {}, "dns")
    dns_tabs = {t["id"]: t["result"] for t in dns["subtabs"]}
    assert ["source", "Source"] in dns_tabs["dnsx"]["columns"]
    dns_filtered = load_workspace(db, program_id, {}, "dns", "massdns")
    dns_filtered_tabs = {t["id"]: t["result"] for t in dns_filtered["subtabs"]}
    assert any(r.get("source") == "massdns"
               for r in dns_filtered_tabs["dnsx"]["rows"])

    db.add_web_url(program_id, "https://sub.example.com/old?p=1",
                   source="gau")
    hist = load_workspace(db, program_id, {}, "historical")
    hist_result = hist["subtabs"][0]["result"]
    assert ["source", "Source"] in hist_result["columns"]
    assert any(r.get("source") == "gau" for r in hist_result["rows"])

    network_ws = load_workspace(db, program_id, {}, "network")
    net_tabs = {t["id"]: t["result"] for t in network_ws["subtabs"]}
    assert ["source", "Source"] in net_tabs["services"]["columns"]
