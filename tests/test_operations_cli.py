"""Smoke coverage for scanner.cli.operations click groups.

Invokes read-only commands against a template-DB copy via CliRunner and
unit-tests the pure _parse_raw_http helper. Write-path commands are
covered elsewhere (test_cli_operator, test_hunt_crash_regressions).
"""
import os

os.environ.setdefault("SCANNER_ENCRYPTION_KEY", "test-key")

from click.testing import CliRunner

from scanner.cli import operations as ops
from tests.conftest import make_database


def _dbpath():
    db = make_database()
    pid = db.create_program("p")
    path = db.path
    db.close()
    return path, pid


def test_parse_raw_http_headers_and_body():
    out = ops._parse_raw_http(
        "HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Test: 1\r\n\r\nhello")
    assert out["headers"] == {"Server": "nginx", "X-Test": "1"}
    assert out["body"] == "hello"
    bare = ops._parse_raw_http("no-headers")
    assert bare["headers"] == {}
    assert bare["body"] == ""


def test_findings_list_empty_db():
    path, pid = _dbpath()
    runner = CliRunner()
    res = runner.invoke(ops.findings, ["list", "--db", path])
    assert res.exit_code == 0, res.output
    res = runner.invoke(
        ops.findings, ["list", "--db", path, "--program", str(pid)])
    assert res.exit_code == 0, res.output
    res = runner.invoke(ops.findings, ["board", "--db", path])
    assert res.exit_code == 0, res.output


def test_tech_and_kb_list_empty_db():
    path, _pid = _dbpath()
    runner = CliRunner()
    for group in (ops.tech, ops.kb):
        res = runner.invoke(group, ["list", "--db", path])
        assert res.exit_code == 0, res.output


def test_program_scoped_read_commands():
    path, pid = _dbpath()
    runner = CliRunner()
    cases = [
        (ops.parameters, ["stats", "--db", path, "--program", str(pid)]),
        (ops.analytics, ["summary", "--db", path, "--program", str(pid)]),
        (ops.timeline, ["list", "--db", path, "--program", str(pid)]),
    ]
    for group, argv in cases:
        res = runner.invoke(group, argv)
        assert res.exit_code == 0, res.output


def test_quality_audit_runs():
    path, _pid = _dbpath()
    runner = CliRunner()
    res = runner.invoke(ops.quality, ["audit", "--db", path])
    assert res.exit_code == 0, res.output
    assert "PASS" in res.output or "FAIL" in res.output


def test_dashboard_pages_lists():
    runner = CliRunner()
    res = runner.invoke(ops.dashboard, ["pages"])
    assert res.exit_code == 0, res.output
    assert res.output.strip()
