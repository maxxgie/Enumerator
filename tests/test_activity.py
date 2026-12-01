"""Tests for the animated terminal activity system."""

from __future__ import annotations

import time

from scanner.cli.activity import Activity, family_for


def test_family_for_maps_modules():
    assert family_for("recon") == "recon"
    assert family_for("crawl") == "crawler"
    assert family_for("dns") == "dns"
    assert family_for("security") == "security"
    assert family_for("takeover") == "security"
    assert family_for("report") == "report"
    assert family_for("worker") == "worker"
    assert family_for("unknown") == "generic"
    assert family_for("") == "generic"
    assert family_for("preset:quick") == "generic"


def test_plain_mode_emits_no_ansi(capsys):
    with Activity("recon", enabled=False) as act:
        act.bump(items=3, discoveries=5, findings=1, errors=2)
    out = capsys.readouterr().out
    assert "\033" not in out
    assert "recon" in out
    assert "started" in out
    assert "done" in out


def test_plain_mode_reports_real_stats(capsys):
    with Activity("crawl", total=10, enabled=False) as act:
        act.bump(items=4, discoveries=7, findings=2)
        act.apply_result({"pages": 6, "js_files": 9, "findings": 3})
    out = capsys.readouterr().out
    # items 4 + 6 pages = 10 of 10; discoveries 7 + 9 = 16; findings 2 + 3 = 5
    assert "items=10/10" in out
    assert "discoveries=16" in out
    assert "findings=5" in out


def test_stats_start_at_zero():
    act = Activity("recon", enabled=False)
    assert act.stats.items == 0
    assert act.stats.discoveries == 0
    assert act.stats.findings == 0
    assert act.stats.errors == 0


def test_apply_result_ignores_non_dict():
    act = Activity("recon", enabled=False)
    act.apply_result(["not", "a", "dict"])  # type: ignore[arg-type]
    assert act.stats.items == 0


def test_animated_thread_starts_and_stops():
    act = Activity("security", enabled=True, fps=20.0)
    act.start()
    assert act.animated is True
    time.sleep(0.05)
    act.bump(items=1, findings=1)
    act.stop()
    assert act._thread is None


def test_context_manager_stops_thread():
    with Activity("report", enabled=True, fps=20.0) as act:
        act.bump(items=2)
        assert act._thread is not None
    assert act._thread is None