"""Tests for the animated active-work indicator (``>`` -> ``>>`` -> ``>>>``)."""

from __future__ import annotations

import time

from scanner.cli.activity import Activity


def test_start_emits_module_marker(capsys):
    with Activity("recon"):
        pass
    out = capsys.readouterr().out
    assert ">>>recon" in out
    assert "<<<recon" in out


def test_set_module_emits_marker(capsys):
    with Activity("recon") as act:
        act.set_module("crawl")
    out = capsys.readouterr().out
    assert ">>>recon" in out
    assert ">>>crawl" in out
    assert "<<<crawl" in out  # stop reports the latest module


def test_not_animated_without_tty():
    # pytest captures stdout (not a TTY) -> static mode.
    act = Activity("recon")
    assert act.animated is False


def test_complete_and_fail_markers(capsys):
    with Activity("recon") as act:
        act.complete()
    assert "<<<recon ok" in capsys.readouterr().out

    with Activity("recon") as act:
        act.fail("boom")
    out = capsys.readouterr().out
    assert "<<<recon failed: boom" in out


def test_stats_tracked_silently(capsys):
    with Activity("crawl", total=10) as act:
        act.bump(items=4, discoveries=7, findings=2)
        act.apply_result({"pages": 6, "js_files": 9, "findings": 3})
        assert act.stats.items == 10
        assert act.stats.discoveries == 16
        assert act.stats.findings == 5
    # only the start/stop markers are printed, no stats
    out = capsys.readouterr().out
    assert "items" not in out


def test_static_mode_uses_no_carriage_return(capsys):
    with Activity("recon", enabled=False):
        pass
    out = capsys.readouterr().out
    assert ">>>recon" in out
    assert "\r" not in out  # static mode never rewrites the line


def test_animated_cycles_prefix(capsys):
    act = Activity("recon", enabled=True, fps=60.0)
    with act:
        assert act.animated is True
        time.sleep(0.12)  # several frames at 60fps
    out = capsys.readouterr().out
    # animation rewrote the line in place with growing ``>`` prefixes
    assert "\r" in out
    assert "recon" in out
    assert act._thread is None  # thread joined on stop


def test_set_state_rejects_unknown():
    act = Activity("recon")
    try:
        act.set_state("nonsense")
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")