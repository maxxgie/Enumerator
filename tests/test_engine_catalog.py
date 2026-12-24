"""Tests for the unified engine catalog, capability registry and GUI API."""

from __future__ import annotations

import os
import tempfile

import yaml
from starlette.testclient import TestClient

from scanner.core.config import validate_config
from scanner.engine_ecosystem.builtin import BuiltinEngines
from scanner.engine_ecosystem.catalog import (
    ENGINE_CATALOG,
    MANDATORY_ENGINE_IDS,
    catalog_entry,
    capability_index,
    engine_values,
    engines_with_capability,
)
from scanner.engine_ecosystem.installer import EngineInstaller

PASSWORD = "Password12345!"


def test_catalog_covers_every_mandatory_engine():
    ids = {entry.engine_id for entry in ENGINE_CATALOG}
    missing = [mid for mid in MANDATORY_ENGINE_IDS if mid not in ids]
    assert not missing, f"mandatory engines missing from catalog: {missing}"


def test_catalog_entries_are_complete_and_unique():
    ids = [entry.engine_id for entry in ENGINE_CATALOG]
    assert len(ids) == len(set(ids)), "duplicate catalog engine id"
    for entry in ENGINE_CATALOG:
        assert entry.name and entry.vendor and entry.kind and entry.description
        if entry.install_method in ("projectdiscovery", "github_release"):
            assert entry.repo, f"{entry.engine_id} needs a repo"
            assert entry.binary_names, f"{entry.engine_id} needs binary names"


def test_integrated_engines_are_registered_and_catalogued():
    builtin_ids = set(BuiltinEngines.ids())
    assert {"naabu", "technology_intel", "subfinder", "dnsx", "httpx",
            "katana", "zap"} <= builtin_ids
    for engine_id in builtin_ids:
        assert catalog_entry(engine_id) is not None, f"{engine_id} missing from catalog"
        assert catalog_entry(engine_id).adapter is True


def test_capability_registry_maps_mandatory_fingerprinting():
    index = capability_index()
    for cap in ("favicon", "tls", "headers", "javascript", "tech_detect",
                "subdomain_enumeration", "port_scan", "vulnerability_scan"):
        assert cap in index, f"capability {cap} has no engines"
        assert index[cap]
    assert "httpx" in engines_with_capability("favicon")
    assert "httpx" in engines_with_capability("headers")
    assert "katana" in engines_with_capability("javascript")
    assert "technology_intel" in engines_with_capability("tech_detect")


def test_engine_values_merges_per_engine_overrides():
    cfg = {
        "subfinder_threads": 5,
        "engines": {"subfinder": {"subfinder_threads": 25, "confidence": 0.9}},
    }
    values = engine_values(cfg, "subfinder")
    assert values["subfinder_threads"] == 25
    assert values["confidence"] == 0.9
    # Other engines keep the top-level values only.
    assert engine_values(cfg, "dnsx")["subfinder_threads"] == 5


def test_config_round_trips_engine_settings():
    cfg = validate_config({
        "settings": {"concurrency": 10},
        "engines": {"subfinder": {"subfinder_threads": 12}},
    })
    dumped = cfg.model_dump()
    assert dumped["engines"]["subfinder"]["subfinder_threads"] == 12
    assert validate_config(dumped).engines["subfinder"]["subfinder_threads"] == 12


def test_inspect_is_read_only(tmp_path):
    installer = EngineInstaller(project_root=tmp_path)
    row = installer.inspect("amass")
    assert row["engine_id"] == "amass"
    assert row["installed"] is False
    assert row["adapter"] is True
    assert not (tmp_path / "engines" / "amass").exists()

    builtin_row = installer.inspect("subfinder")
    assert builtin_row["name"] == "Subfinder"
    assert builtin_row["vendor"] == "ProjectDiscovery"
    assert builtin_row["capabilities"]


def _build(tmp: str):
    cfg_path = os.path.join(tmp, "config.yaml")
    audit_path = os.path.join(tmp, "audit.jsonl")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(f"settings:\n  audit_log: {audit_path}\n")
    from scanner.gui_server import create_gui_app

    return create_gui_app(
        db_path=os.path.join(tmp, "gui.db"),
        config_path=cfg_path,
        dist_dir=os.path.join(tmp, "dist"),
    )


def _login(client: TestClient) -> None:
    r = client.post("/api/gui/setup", json={
        "username": "admin", "email": "admin@localhost",
        "password": PASSWORD,
    })
    assert r.status_code == 200, r.text


def test_gui_engine_endpoints_list_and_configure(monkeypatch):
    tmp = tempfile.mkdtemp()
    try:
        app = _build(tmp)
        with TestClient(app) as client:
            _login(client)
            r = client.get("/api/gui/engines")
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["status"] == "ok"
            ids = {row["engine_id"] for row in body["engines"]}
            assert set(MANDATORY_ENGINE_IDS) <= ids
            assert "capabilities" in body

            # Install/update require explicit confirmation (never network in tests).
            r = client.post("/api/gui/engines/subfinder/install", json={})
            assert r.status_code == 200
            assert r.json()["status"] == "error"
            assert "confirmation" in r.json()["error"]
            r = client.post("/api/gui/engines/subfinder/update", json={})
            assert r.status_code == 200
            assert "confirmation" in r.json()["error"]

            # Unknown engine is rejected without touching the filesystem.
            r = client.post("/api/gui/engines/does-not-exist/validate", json={})
            assert r.status_code == 200
            assert r.json()["status"] == "error"

            # Engine settings round-trip through config.yaml and live config.
            r = client.get("/api/gui/engines/subfinder/config")
            assert r.status_code == 200
            assert r.json()["values"]["subfinder_threads"] == 10
            r = client.post("/api/gui/engines/subfinder/config",
                            json={"values": {"subfinder_threads": 25}})
            assert r.status_code == 200, r.text
            assert r.json()["status"] == "ok"
            assert r.json()["values"]["subfinder_threads"] == 25
            assert app.state.cfg.engines["subfinder"]["subfinder_threads"] == 25
            disk = yaml.safe_load(
                open(os.path.join(tmp, "config.yaml"), encoding="utf-8").read())
            assert disk["engines"]["subfinder"]["subfinder_threads"] == 25
            r = client.get("/api/gui/engines/subfinder/config")
            assert r.json()["values"]["subfinder_threads"] == 25

            # Unknown config keys are rejected.
            r = client.post("/api/gui/engines/subfinder/config",
                            json={"values": {"no_such_key": 1}})
            assert r.status_code == 200
            assert r.json()["status"] == "error"
    finally:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def test_gui_engine_writes_require_admin(tmp_path):
    tmp = str(tmp_path)
    app = _build(tmp)
    with TestClient(app) as client:
        _login(client)
        r = client.post("/api/gui/users", json={
            "username": "viewer", "email": "v@localhost",
            "password": PASSWORD, "role": "viewer",
        })
        assert r.status_code == 200, r.text
        viewer = TestClient(app)
        r = viewer.post("/api/gui/login", json={
            "username": "viewer", "password": PASSWORD})
        assert r.status_code == 200, r.text
        r = viewer.post("/api/gui/engines/subfinder/config",
                        json={"values": {"subfinder_threads": 99}})
        assert r.status_code == 403
