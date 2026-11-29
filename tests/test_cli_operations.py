import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from click.testing import CliRunner

from scanner.core.db import Database
from scanner.main import cli


def _seed(tmp: str) -> tuple[str, int, int]:
    db_path = os.path.join(tmp, "scanner.db")
    db = Database(db_path)
    program_id = db.create_program("cli-test", "private", "", "")
    domain_id = db.upsert_domain("example.com")
    scan_id = db.record_scan(domain_id, {"total": 1}, datetime.now(timezone.utc).isoformat())
    finding_id = db.record_finding(scan_id, {
        "subdomain": "www.example.com",
        "matched_service": "GitHub Pages",
        "final_target": "gone.github.io",
        "status": "vulnerable",
        "confidence": 0.9,
        "http_status": 404,
        "risk": {"severity": "high"},
        "evidence": "CNAME gone.github.io",
    }, program_id)
    db.upsert_target(program_id, "critical.example.com", "subdomain", criticality=5)
    db.relate(program_id, "subdomain", "www.example.com", "subdomain",
              "critical.example.com", "cname", 80)
    db.add_api_endpoint(program_id, "POST", "/graphql", source="crawl")
    db.upsert_ip("1.2.3.4", org="Example Cloud", cloud="aws")
    db.add_timeline(program_id, "critical.example.com", "asset_seen")
    db.close()
    return db_path, program_id, finding_id


def _invoke(args: list[str]) -> object:
    return CliRunner().invoke(cli, args)


def test_findings_lifecycle_and_evidence_cli(tmp_path):
    db_path, _program_id, finding_id = _seed(str(tmp_path))
    evidence_path = tmp_path / "evidence.txt"
    evidence_path.write_text("proof", encoding="utf-8")

    result = _invoke(["findings", "list", "--db", db_path])
    assert result.exit_code == 0
    assert "www.example.com" in result.output

    result = _invoke(["findings", "transition", str(finding_id), "reviewing",
                      "--db", db_path])
    assert result.exit_code == 0
    assert "workflow=reviewing" in result.output

    result = _invoke(["findings", "comment", str(finding_id), "triaged",
                      "--db", db_path])
    assert result.exit_code == 0

    result = _invoke(["evidence", "attach", "--finding-id", str(finding_id),
                      "--file", str(evidence_path), "--db", db_path])
    assert result.exit_code == 0

    result = _invoke(["evidence", "verify", "--finding-id", str(finding_id),
                      "--db", db_path])
    assert result.exit_code == 0
    assert "ok" in result.output

    result = _invoke(["findings", "show", str(finding_id), "--db", db_path])
    assert result.exit_code == 0
    assert "evidence" in result.output


def test_reports_timeline_paths_and_infrastructure_cli(tmp_path):
    db_path, program_id, _finding_id = _seed(str(tmp_path))
    out_dir = tmp_path / "reports"

    result = _invoke(["reports", "generate", "--program", str(program_id),
                      "--out", str(out_dir), "--format", "json",
                      "--db", db_path])
    assert result.exit_code == 0
    assert ".json" in result.output

    result = _invoke(["reports", "list", "--db", db_path])
    assert result.exit_code == 0
    assert "meta" in result.output

    result = _invoke(["reports", "sign", "1", "--dir", str(out_dir),
                      "--db", db_path])
    assert result.exit_code == 0

    result = _invoke(["reports", "verify", "1", "--dir", str(out_dir),
                      "--db", db_path])
    assert result.exit_code == 0
    assert "ok" in result.output

    result = _invoke(["timeline", "list", "--program", str(program_id),
                      "--db", db_path])
    assert result.exit_code == 0
    assert "asset_seen" in result.output

    result = _invoke(["attack-paths", "list", "--program", str(program_id),
                      "--db", db_path])
    assert result.exit_code == 0
    assert "critical.example.com" in result.output

    result = _invoke(["cloud", "list", "--program", str(program_id),
                      "--db", db_path])
    assert result.exit_code == 0
    assert "aws" in result.output

    result = _invoke(["graphql", "endpoints", "--program", str(program_id),
                      "--db", db_path])
    assert result.exit_code == 0
    assert "/graphql" in result.output

    result = _invoke(["storage", "list", "--program", str(program_id),
                      "--db", db_path])
    assert result.exit_code == 0