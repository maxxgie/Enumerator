"""Phase 2 test suite — config validation, resume, wildcard, multi-signal, SARIF, metrics."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.core.config import Fingerprint, load_config
from scanner.core.metrics import Metrics
from scanner.core.state import ScanState
from scanner.platform.infra.queue import ScanQueue, apply_speed
from scanner.reporting.report import Report
from scanner.verify.fingerprints import Fingerprint as FP
from scanner.verify.fingerprints import FingerprintDB

FIX = Path(__file__).resolve().parent / "fixtures"


def make_db() -> FingerprintDB:
    return FingerprintDB([
        FP("GitHub Pages", "github.io", "There isn't a GitHub Pages site here", 404, "high"),
        FP("AWS S3", "s3.amazonaws.com", "NoSuchBucket", 404, "high"),
        FP("Heroku", "herokuapp.com", "No such app", 404, "medium"),
    ])


def test_config_validation_ok():
    cfg = load_config(Path(__file__).resolve().parent.parent / "scanner" / "config.yaml")
    assert cfg.settings.concurrency >= 1
    assert cfg.settings.speed in {"fast", "normal", "deep"}
    assert isinstance(cfg.fingerprints[0], Fingerprint)


def test_config_validation_bad():
    bad = {"settings": {"speed": "turbo"}, "fingerprints": [
        {"service": "X", "cname_pattern": "x.io", "fingerprint": "x", "confidence": "ultra"}]}
    import yaml
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "bad.yaml"
        p.write_text(yaml.safe_dump(bad), encoding="utf-8")
        try:
            load_config(p)
            raise AssertionError("expected ValueError")
        except ValueError as exc:
            assert "speed" in str(exc) or "confidence" in str(exc)


def test_chain_aware_match():
    db = make_db()
    assert db.match_chain(["app.example.com", "foo.github.io"]).service == "GitHub Pages"
    assert db.match_chain(["app.example.com"]) is None


def test_multi_signal_and_wildcard():
    db = make_db()
    gh = db.match_cname("foo.github.io")
    body = (FIX / "github_pages_404.txt").read_text()
    assert db.classify(gh, body, 404) == "vulnerable"
    assert db.classify(gh, body, 404, wildcard=True) == "needs_manual_verification"
    hk = db.match_cname("app.herokuapp.com")
    hbody = (FIX / "heroku_404.txt").read_text()
    assert db.classify(hk, hbody, 404) == "needs_manual_verification"


def test_speed_presets():
    assert apply_speed({"concurrency": 1}, "fast")["concurrency"] == 200
    assert apply_speed({"concurrency": 1}, "deep")["per_request_delay"] == 0.5


def test_resume_state():
    with tempfile.TemporaryDirectory() as d:
        st = ScanState("example.com", d)
        assert st.load() is False
        st.mark_done("a.example.com", {"status": "vulnerable"})
        st.checkpoint()
        st2 = ScanState("example.com", d)
        assert st2.load() is True
        assert st2.is_done("a.example.com")
        assert not st2.is_done("b.example.com")


def test_metrics_and_sarif():
    m = Metrics()
    m.inc("subdomains_discovered", 100)
    m.inc("confirmed_total")
    m.set_gauge("scan_duration_seconds", 1.5)
    assert "scan_confirmed_total 1" in m.render()
    with tempfile.TemporaryDirectory() as d:
        report = Report(d)
        results = [{"subdomain": "a.github.io", "final_target": "a.github.io",
                    "matched_service": "GitHub Pages", "status": "vulnerable",
                    "confidence": "high", "http_status": 404, "evidence": "x"}]
        saved = report.save(["example.com"], results, 1.0)
        import json
        sarif = json.loads(Path(saved["sarif"]).read_text())
        assert sarif["version"] == "2.1.0"
        assert sarif["runs"][0]["results"][0]["ruleId"] == "GitHub Pages"


def test_queue_cancel():
    q = ScanQueue(hosts=["a", "b", "c"])
    q.cancel()

    async def w(h):
        return {"subdomain": h}

    import asyncio
    res = asyncio.run(q.run(w, 2))
    assert res == []


if __name__ == "__main__":
    test_config_validation_ok()
    test_config_validation_bad()
    test_chain_aware_match()
    test_multi_signal_and_wildcard()
    test_speed_presets()
    test_resume_state()
    test_metrics_and_sarif()
    test_queue_cancel()
    print("All Phase 2 tests passed.")