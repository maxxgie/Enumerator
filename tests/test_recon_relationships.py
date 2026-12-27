"""Tests for recon relationship graph fallback synthesis."""

from __future__ import annotations

from scanner.platform.recon.recon_capabilities import Recorder, build_relationships


def test_build_relationships_fallback_synthesis(fresh_db, program_id) -> None:
    fresh_db.upsert_target(program_id, "app.example.com", "subdomain")
    fresh_db.upsert_target(program_id, "api.example.com", "subdomain")

    result = build_relationships(fresh_db, program_id)
    edges = result["edges"]
    assert edges, "expected synthesized edges"
    relations = {e["relation"] for e in edges}
    assert "child_of" in relations
    targets = {e["target"] for e in edges}
    assert "example.com" in targets

    nodes = {n["value"] for n in result["nodes"]}
    assert "app.example.com" in nodes
    assert "example.com" in nodes


def test_recorder_upsert_subdomain_relates_parent(fresh_db, program_id) -> None:
    rec = Recorder(fresh_db, program_id, "dns-enumeration", "run-1", "example.com")
    rec.upsert_target("app.example.com", "subdomain")

    rels = fresh_db.list_relations(program_id)
    child = [r for r in rels if r["relation"] == "child_of"]
    assert any(
        r["src_value"] == "app.example.com" and r["dst_value"] == "example.com"
        for r in child
    ), rels


def test_build_relationships_asset_filter(fresh_db, program_id) -> None:
    fresh_db.upsert_target(program_id, "app.example.com", "subdomain")
    result = build_relationships(fresh_db, program_id, asset="app.example.com")
    assert result["asset"] == "app.example.com"
    assert all(
        e["source"].lower() == "app.example.com"
        or e["target"].lower() == "app.example.com"
        for e in result["edges"]
    )