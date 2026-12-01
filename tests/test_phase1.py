"""Phase 1 test suite — validates scope, fingerprints, and report logic."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.core.scope import Scope, ScopeError
from scanner.reporting.report import Report
from scanner.verify.fingerprints import Fingerprint, FingerprintDB


def make_db() -> FingerprintDB:
    return FingerprintDB([
        Fingerprint("GitHub Pages", "github.io", "There isn't a GitHub Pages site here", 404, "high"),
        Fingerprint("AWS S3", "s3.amazonaws.com", "NoSuchBucket", 404, "high"),
        Fingerprint("Heroku", "herokuapp.com", "No such app", 404, "medium"),
    ])


def test_scope_in_and_out():
    scope = Scope(allow=["example.com"], exclude=["bad.example.com"])
    assert scope.is_in_scope("app.example.com")
    assert scope.is_in_scope("example.com")
    assert not scope.is_in_scope("evil.com")
    assert not scope.is_in_scope("bad.example.com")
    try:
        scope.enforce("evil.com")
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass


def test_cname_matching():
    db = make_db()
    assert db.match_cname("foo.github.io").service == "GitHub Pages"
    assert db.match_cname("bucket.s3.amazonaws.com").service == "AWS S3"
    assert db.match_cname("app.herokuapp.com").service == "Heroku"
    assert db.match_cname("normal.example.com") is None


def test_classification():
    db = make_db()
    gh = db.match_cname("foo.github.io")
    assert db.classify(gh, "There isn't a GitHub Pages site here", 404) == "vulnerable"
    hk = db.match_cname("app.herokuapp.com")
    assert db.classify(hk, "No such app", 404) == "needs_manual_verification"
    assert db.classify(gh, "all good", 200) == "not_vulnerable"


def test_report_generation(tmp_path):
    report = Report(tmp_path)
    results = [
        {"subdomain": "a.github.io", "final_target": "a.github.io", "matched_service": "GitHub Pages",
         "status": "vulnerable", "confidence": "high", "http_status": 404, "evidence": "x"},
        {"subdomain": "b.example.com", "final_target": None, "matched_service": None,
         "status": "no_fingerprint_match", "confidence": None, "http_status": 200},
    ]
    saved = report.save(["example.com"], results, 1.23)
    assert Path(saved["json"]).exists()
    assert Path(saved["csv"]).exists()
    assert Path(saved["markdown"]).exists()
    assert saved["summary"]["confirmed"] == 1
    assert saved["summary"]["total"] == 2


if __name__ == "__main__":
    test_scope_in_and_out()
    test_cname_matching()
    test_classification()
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        test_report_generation(Path(d))
    print("All Phase 1 tests passed.")