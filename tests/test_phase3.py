"""Phase 3 test suite — risk, assets, monitor, plugins, FP reduction, report formats."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.platform.ops.plugins import load_custom_fingerprints, merge
from scanner.reporting.report import Report
from scanner.risk import risk as risk_mod
from scanner.risk.assets import AssetInventory
from scanner.risk.monitor import Monitor
from scanner.verify.fingerprints import Fingerprint as FP
from scanner.verify.fingerprints import FingerprintDB


def make_db() -> FingerprintDB:
    return FingerprintDB([
        FP("GitHub Pages", "github.io", "There isn't a GitHub Pages site here", 404, "high"),
        FP("Heroku", "herokuapp.com", "No such app", 404, "medium"),
    ])


def test_risk_scoring():
    r = {"status": "vulnerable", "matched_service": "GitHub Pages", "confidence": "high"}
    out = risk_mod.score(r)
    assert out["severity"] in ("high", "critical")
    assert out["priority"] >= 70
    low = risk_mod.score({"status": "no_fingerprint_match"})
    assert low["severity"] == "informational"


def test_fp_reduction_via_classify():
    db = make_db()
    gh = db.match_cname("foo.github.io")
    assert db.classify(gh, "There isn't a GitHub Pages site here", 404) == "vulnerable"


def test_assets_inventory():
    with tempfile.TemporaryDirectory() as d:
        inv = AssetInventory(d)
        inv.record("example.com", [
            {"subdomain": "a.github.io", "cname_chain": ["a.github.io"],
             "matched_service": "GitHub Pages", "status": "vulnerable",
             "risk": {"severity": "high"}}])
        inv.tag("a.github.io", "prod")
        data = AssetInventory(d)
        assert "a.github.io" in data.data["domains"]["example.com"]["subdomains"]


def test_monitor_diff():
    with tempfile.TemporaryDirectory() as d:
        mon = Monitor(d)
        first = mon.diff("example.com", [
            {"subdomain": "a.github.io", "status": "vulnerable"}])
        assert first["total"] == 1
        second = mon.diff("example.com", [
            {"subdomain": "a.github.io", "status": "vulnerable"},
            {"subdomain": "b.github.io", "status": "vulnerable"}])
        assert "b.github.io" in second["added"]
        assert "b.github.io" in second["new_takeover_risk"]


def test_custom_fingerprints():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "extra.yaml"
        p.write_text("- service: Test\n  cname_pattern: test.io\n  fingerprint: nope\n"
                     "  http_status: 404\n  confidence: high\n", encoding="utf-8")
        extra = load_custom_fingerprints(p)
        merged = merge(make_db(), extra)
        assert merged.match_cname("x.test.io").service == "Test"


def test_report_formats():
    with tempfile.TemporaryDirectory() as d:
        report = Report(d)
        results = [{"subdomain": "a.github.io", "final_target": "a.github.io",
                    "matched_service": "GitHub Pages", "status": "vulnerable",
                    "confidence": "high", "http_status": 404, "evidence": "x",
                    "risk": {"severity": "high"}}]
        saved = report.save(["example.com"], results, 1.0)
        for key in ("json", "csv", "markdown", "html", "xml", "sarif"):
            assert Path(saved[key]).exists(), key


if __name__ == "__main__":
    test_risk_scoring()
    test_fp_reduction_via_classify()
    test_assets_inventory()
    test_monitor_diff()
    test_custom_fingerprints()
    test_report_formats()
    print("All Phase 3 tests passed.")