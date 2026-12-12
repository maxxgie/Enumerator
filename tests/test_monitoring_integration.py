"""Integration tests for Continuous Monitoring (Category 10)."""

from datetime import datetime, timedelta

import httpx
import pytest

from scanner.platform.monitoring.engine import (
    DeltaReporter,
    FindingDelta,
    FindingRegression,
    FindingRegressionTracker,
    MonitoringEngine,
    NotificationChannel,
    NotificationConfig,
    NotificationEngine,
    ScanSchedule,
    ScanScheduler,
    ScheduleType,
    Severity,
)


class TestScanSchedule:
    """Test ScanSchedule dataclass."""

    def test_schedule_creation(self):
        """Test creating a scan schedule."""
        schedule = ScanSchedule(
            schedule_id="test-schedule-1",
            name="Daily Scan",
            target_url="https://api.example.com",
            schedule_type=ScheduleType.CRON,
            cron_expression="0 2 * * *",
            scan_config={"auth_profile": "default"},
            enabled=True,
        )

        assert schedule.schedule_id == "test-schedule-1"
        assert schedule.name == "Daily Scan"
        assert schedule.target_url == "https://api.example.com"
        assert schedule.schedule_type == ScheduleType.CRON
        assert schedule.cron_expression == "0 2 * * *"
        assert schedule.enabled is True
        assert schedule.run_count == 0

    def test_interval_schedule(self):
        """Test interval-based schedule."""
        schedule = ScanSchedule(
            schedule_id="test-interval",
            name="Hourly Scan",
            target_url="https://api.example.com",
            schedule_type=ScheduleType.INTERVAL,
            interval_seconds=3600,
        )

        assert schedule.schedule_type == ScheduleType.INTERVAL
        assert schedule.interval_seconds == 3600


class TestScanScheduler:
    """Test the ScanScheduler."""

    def test_scheduler_initialization(self):
        """Test ScanScheduler initialization."""
        scheduler = ScanScheduler()
        assert scheduler is not None
        assert scheduler.running is False
        assert len(scheduler.schedules) == 0

    def test_add_schedule(self):
        """Test adding a schedule."""
        scheduler = ScanScheduler()

        schedule = ScanSchedule(
            schedule_id="test-1",
            name="Test Schedule",
            target_url="https://example.com",
            schedule_type=ScheduleType.INTERVAL,
            interval_seconds=3600,
        )

        scheduler.add_schedule(schedule)

        assert "test-1" in scheduler.schedules
        assert scheduler.get_schedule("test-1") == schedule
        assert schedule.next_run is not None

    def test_remove_schedule(self):
        """Test removing a schedule."""
        scheduler = ScanScheduler()

        schedule = ScanSchedule(
            schedule_id="test-remove",
            name="To Remove",
            target_url="https://example.com",
            schedule_type=ScheduleType.INTERVAL,
            interval_seconds=3600,
        )

        scheduler.add_schedule(schedule)
        assert scheduler.remove_schedule("test-remove") is True
        assert "test-remove" not in scheduler.schedules
        assert scheduler.remove_schedule("nonexistent") is False

    def test_list_schedules(self):
        """Test listing schedules."""
        scheduler = ScanScheduler()

        for i in range(3):
            s = ScanSchedule(
                schedule_id=f"sched-{i}",
                name=f"Schedule {i}",
                target_url="https://example.com",
                schedule_type=ScheduleType.INTERVAL,
                interval_seconds=3600,
            )
            scheduler.add_schedule(s)

        schedules = scheduler.list_schedules()
        assert len(schedules) == 3

    def test_calculate_next_run_cron(self):
        """Test next run calculation for cron schedules."""
        scheduler = ScanScheduler()

        schedule = ScanSchedule(
            schedule_id="cron-test",
            name="Cron Test",
            target_url="https://example.com",
            schedule_type=ScheduleType.CRON,
            cron_expression="0 2 * * *",  # Daily at 2 AM
        )

        scheduler.add_schedule(schedule)

        # Next run should be calculated
        assert schedule.next_run is not None
        assert schedule.next_run > datetime.now().timestamp()

    def test_calculate_next_run_interval(self):
        """Test next run calculation for interval schedules."""
        scheduler = ScanScheduler()

        schedule = ScanSchedule(
            schedule_id="interval-test",
            name="Interval Test",
            target_url="https://example.com",
            schedule_type=ScheduleType.INTERVAL,
            interval_seconds=1800,  # 30 minutes
        )

        scheduler.add_schedule(schedule)

        assert schedule.next_run is not None
        # Should be approximately 30 minutes from now
        expected = datetime.now() + timedelta(seconds=1800)
        assert abs(schedule.next_run - expected.timestamp()) < 60


class TestFindingRegressionTracker:
    """Test the FindingRegressionTracker."""

    def test_tracker_initialization(self):
        """Test FindingRegressionTracker initialization."""
        tracker = FindingRegressionTracker()
        assert tracker is not None
        assert len(tracker.regressions) == 0

    def test_track_finding_new(self):
        """Test tracking a new finding."""
        tracker = FindingRegressionTracker()

        finding = {
            "id": "finding-1",
            "type": "SQL Injection",
            "endpoint": "/api/users",
            "parameter": "id",
            "payload": "' OR 1=1--",
            "severity": "high",
        }

        regression = tracker.track_finding(finding)

        assert isinstance(regression, FindingRegression)
        assert regression.finding_id == "finding-1"
        assert regression.occurrences == 1
        assert regression.status == "open"
        # Timestamps may differ slightly due to execution time
        assert regression.first_seen <= regression.last_seen
        assert abs(regression.first_seen - regression.last_seen) < 1.0

    def test_track_finding_existing(self):
        """Test tracking an existing finding (increments occurrences)."""
        tracker = FindingRegressionTracker()

        finding = {
            "type": "XSS",
            "endpoint": "/search",
            "parameter": "q",
            "payload": "<script>alert(1)</script>",
            "severity": "medium",
        }

        reg1 = tracker.track_finding(finding)
        reg2 = tracker.track_finding(finding)

        assert reg1.finding_hash == reg2.finding_hash
        assert reg2.occurrences == 2
        assert reg2.last_seen >= reg1.last_seen

    def test_check_regression(self):
        """Test checking for regression."""
        tracker = FindingRegressionTracker()

        finding = {
            "type": "IDOR",
            "endpoint": "/api/users/1",
            "parameter": "id",
            "payload": "2",
            "severity": "high",
        }

        tracker.track_finding(finding)
        regression = tracker.check_regression(finding)

        assert regression is not None
        assert regression.finding_hash == tracker._hash_finding(finding)

    def test_get_regressions(self):
        """Test getting all regressions."""
        tracker = FindingRegressionTracker()

        findings = [
            {"type": "SQLi", "endpoint": "/a", "parameter": "id", "payload": "1", "severity": "high"},
            {"type": "XSS", "endpoint": "/b", "parameter": "q", "payload": "<script>", "severity": "medium"},
            {"type": "CSRF", "endpoint": "/c", "parameter": "token", "payload": "x", "severity": "low"},
        ]

        for f in findings:
            tracker.track_finding(f)

        regressions = tracker.get_regressions()
        assert len(regressions) == 3

    def test_get_regressions_since(self):
        """Test getting regressions since a timestamp."""
        tracker = FindingRegressionTracker()

        finding = {"type": "Test", "endpoint": "/test", "parameter": "p", "payload": "x", "severity": "info"}
        tracker.track_finding(finding)

        since = datetime.now().timestamp() + 10  # Future time
        regressions = tracker.get_regressions(since=since)
        assert len(regressions) == 0

        since_past = datetime.now().timestamp() - 10
        regressions = tracker.get_regressions(since=since_past)
        assert len(regressions) == 1

    def test_hash_finding(self):
        """Test finding hash generation."""
        tracker = FindingRegressionTracker()

        finding1 = {"type": "SQLi", "endpoint": "/api", "parameter": "id", "payload": "' OR 1=1--"}
        finding2 = {"type": "SQLi", "endpoint": "/api", "parameter": "id", "payload": "' OR 1=1--"}
        finding3 = {"type": "XSS", "endpoint": "/api", "parameter": "q", "payload": "<script>"}

        hash1 = tracker._hash_finding(finding1)
        hash2 = tracker._hash_finding(finding2)
        hash3 = tracker._hash_finding(finding3)

        assert hash1 == hash2  # Same finding = same hash
        assert hash1 != hash3  # Different finding = different hash
        assert len(hash1) == 16  # Truncated SHA256


class TestDeltaReporter:
    """Test the DeltaReporter."""

    def test_reporter_initialization(self):
        """Test DeltaReporter initialization."""
        tracker = FindingRegressionTracker()
        reporter = DeltaReporter(tracker)
        assert reporter.tracker == tracker

    def test_compare_scans_new_findings(self):
        """Test comparing scans with new findings."""
        tracker = FindingRegressionTracker()
        reporter = DeltaReporter(tracker)

        current = {
            "scan_id": "scan-2",
            "findings": [
                {"type": "SQLi", "endpoint": "/api/users", "parameter": "id", "payload": "1", "severity": "high"},
                {"type": "XSS", "endpoint": "/search", "parameter": "q", "payload": "<script>", "severity": "medium"},
            ],
        }

        previous = {
            "scan_id": "scan-1",
            "findings": [
                {"type": "SQLi", "endpoint": "/api/users", "parameter": "id", "payload": "1", "severity": "high"},
            ],
        }

        delta = reporter.compare_scans(current, previous)

        assert isinstance(delta, FindingDelta)
        assert delta.scan_id == "scan-2"
        assert delta.previous_scan_id == "scan-1"
        assert len(delta.new_findings) == 1
        assert delta.new_findings[0]["type"] == "XSS"
        assert len(delta.unchanged_findings) == 1
        assert delta.summary["new"] == 1
        assert delta.summary["unchanged"] == 1

    def test_compare_scans_resolved_findings(self):
        """Test comparing scans with resolved findings."""
        tracker = FindingRegressionTracker()
        reporter = DeltaReporter(tracker)

        current = {
            "scan_id": "scan-2",
            "findings": [
                {"type": "XSS", "endpoint": "/search", "parameter": "q", "payload": "<script>", "severity": "medium"},
            ],
        }

        previous = {
            "scan_id": "scan-1",
            "findings": [
                {"type": "SQLi", "endpoint": "/api/users", "parameter": "id", "payload": "1", "severity": "high"},
                {"type": "XSS", "endpoint": "/search", "parameter": "q", "payload": "<script>", "severity": "medium"},
            ],
        }

        delta = reporter.compare_scans(current, previous)

        assert len(delta.resolved_findings) == 1
        assert delta.resolved_findings[0]["type"] == "SQLi"
        assert delta.summary["resolved"] == 1

    def test_compare_scans_changed_findings(self):
        """Test comparing scans with changed findings."""
        tracker = FindingRegressionTracker()
        reporter = DeltaReporter(tracker)

        current = {
            "scan_id": "scan-2",
            "findings": [
                {"type": "SQLi", "endpoint": "/api/users", "parameter": "id", "payload": "1", "severity": "critical"},
            ],
        }

        previous = {
            "scan_id": "scan-1",
            "findings": [
                {"type": "SQLi", "endpoint": "/api/users", "parameter": "id", "payload": "1", "severity": "high"},
            ],
        }

        delta = reporter.compare_scans(current, previous)

        assert len(delta.changed_findings) == 1
        assert delta.changed_findings[0]["current"]["severity"] == "critical"
        assert delta.changed_findings[0]["previous"]["severity"] == "high"
        assert delta.summary["changed"] == 1

    def test_generate_report(self):
        """Test generating a delta report."""
        tracker = FindingRegressionTracker()
        reporter = DeltaReporter(tracker)

        current = {
            "scan_id": "scan-2",
            "findings": [
                {"type": "NewFinding", "endpoint": "/new", "parameter": "p", "payload": "x", "severity": "high"},
            ],
        }

        previous = {
            "scan_id": "scan-1",
            "findings": [
                {"type": "OldFinding", "endpoint": "/old", "parameter": "p", "payload": "x", "severity": "medium"},
            ],
        }

        delta = reporter.compare_scans(current, previous)
        report = reporter.generate_report(delta)

        assert isinstance(report, str)
        assert "scan-2" in report
        assert "scan-1" in report
        assert "New Findings" in report
        assert "Resolved Findings" in report
        assert "NewFinding" in report
        assert "OldFinding" in report


class TestNotificationEngine:
    """Test the NotificationEngine."""

    def test_engine_initialization(self):
        """Test NotificationEngine initialization."""
        engine = NotificationEngine()
        assert engine is not None
        assert len(engine.channels) == 0

    def test_add_channel(self):
        """Test adding notification channels."""
        engine = NotificationEngine()

        config = NotificationConfig(
            channel=NotificationChannel.CONSOLE,
            enabled=True,
            severity_filter=[Severity.INFO, Severity.HIGH, Severity.CRITICAL],
            config={},
        )

        engine.add_channel(config)
        assert len(engine.channels) == 1
        assert engine.channels[0].channel == NotificationChannel.CONSOLE

    def test_remove_channel(self):
        """Test removing notification channels."""
        engine = NotificationEngine()

        config = NotificationConfig(
            channel=NotificationChannel.EMAIL,
            enabled=True,
            severity_filter=[Severity.CRITICAL],
            config={"smtp_host": "localhost", "smtp_port": 587, "username": "test", "password": "test", "from_addr": "test@test.com", "to_addrs": ["admin@test.com"]},
        )

        engine.add_channel(config)
        assert engine.remove_channel(NotificationChannel.EMAIL) is True
        assert len(engine.channels) == 0
        assert engine.remove_channel(NotificationChannel.SLACK) is False

    @pytest.mark.asyncio
    async def test_webhook_timestamp_is_timezone_aware(self, monkeypatch):
        captured = {}

        class _Response:
            status_code = 202

            def raise_for_status(self):
                return None

        class _Client:
            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def post(self, url, json=None, headers=None, timeout=None):
                captured.update(json or {})
                return _Response()

        monkeypatch.setattr(httpx, "AsyncClient", _Client)
        engine = NotificationEngine()
        channel = NotificationConfig(
            channel=NotificationChannel.WEBHOOK,
            enabled=True,
            severity_filter=[Severity.INFO],
            config={"url": "https://hooks.example.test/notify"},
        )

        result = await engine._send_webhook(
            channel, "Title", "Message", Severity.INFO, {"key": "value"})

        assert result == {"status": 202}
        assert datetime.fromisoformat(captured["timestamp"]).tzinfo is not None


class TestMonitoringEngine:
    """Test the main MonitoringEngine integration."""

    @pytest.mark.asyncio
    async def test_engine_initialization(self):
        """Test MonitoringEngine initialization."""
        engine = MonitoringEngine()
        assert engine is not None
        assert engine.scheduler is not None
        assert engine.regression_tracker is not None
        assert engine.delta_reporter is not None
        assert engine.notification_engine is not None
        assert len(engine.scan_history) == 0

    @pytest.mark.asyncio
    async def test_add_and_run_schedule(self):
        """Test adding a schedule and running it."""
        engine = MonitoringEngine()

        schedule = ScanSchedule(
            schedule_id="test-scan",
            name="Test Scan",
            target_url="https://api.example.com",
            schedule_type=ScheduleType.INTERVAL,
            interval_seconds=3600,
            scan_config={"profile": "quick"},
        )

        engine.scheduler.add_schedule(schedule)

        # Run the scheduled scan
        result = await engine.run_scheduled_scan(schedule)

        assert "scan_id" in result
        assert result["schedule_id"] == "test-scan"
        assert result["target_url"] == "https://api.example.com"
        assert "findings" in result
        assert "summary" in result
        assert len(engine.scan_history) == 1

    @pytest.mark.asyncio
    async def test_multiple_scans_generate_delta(self):
        """Test that multiple scans generate delta reports."""
        engine = MonitoringEngine()

        schedule = ScanSchedule(
            schedule_id="delta-test",
            name="Delta Test",
            target_url="https://api.example.com",
            schedule_type=ScheduleType.INTERVAL,
            interval_seconds=3600,
        )

        # Mock _execute_scan to return findings
        async def mock_execute(config):
            return {
                "findings": [
                    {"type": "SQLi", "endpoint": "/api/users", "parameter": "id", "payload": "1", "severity": "high"},
                ],
                "summary": {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0},
            }

        engine._execute_scan = mock_execute

        # First scan
        await engine.run_scheduled_scan(schedule)
        assert len(engine.scan_history) == 1

        # Second scan with same findings
        await engine.run_scheduled_scan(schedule)
        assert len(engine.scan_history) == 2

        # Check delta report
        last_scan = engine.scan_history[-1]
        delta_report = engine.get_delta_report(last_scan["scan_id"])

        assert delta_report is not None
        assert "Delta Report" in delta_report

    @pytest.mark.asyncio
    async def test_get_scan_history(self):
        """Test getting scan history."""
        engine = MonitoringEngine()

        for i in range(5):
            schedule = ScanSchedule(
                schedule_id=f"hist-{i}",
                name=f"History {i}",
                target_url="https://example.com",
                schedule_type=ScheduleType.INTERVAL,
                interval_seconds=3600,
            )
            await engine.run_scheduled_scan(schedule)

        history = engine.get_scan_history(limit=3)
        assert len(history) == 3

        history_all = engine.get_scan_history(limit=100)
        assert len(history_all) == 5

    @pytest.mark.asyncio
    async def test_regression_detection(self):
        """Test regression detection across scans."""
        engine = MonitoringEngine()

        # Mock _execute_scan to return varying findings
        call_count = {"count": 0}

        async def mock_execute(config):
            call_count["count"] += 1
            if call_count["count"] == 1:
                return {
                    "findings": [
                        {"type": "SQLi", "endpoint": "/api/users", "parameter": "id", "payload": "1", "severity": "high"},
                    ],
                    "summary": {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0},
                }
            elif call_count["count"] == 2:
                return {
                    "findings": [
                        {"type": "XSS", "endpoint": "/search", "parameter": "q", "payload": "<script>", "severity": "medium"},
                    ],
                    "summary": {"total": 1, "critical": 0, "high": 0, "medium": 1, "low": 0},
                }
            else:
                return {
                    "findings": [
                        {"type": "SQLi", "endpoint": "/api/users", "parameter": "id", "payload": "1", "severity": "high"},  # Regression!
                    ],
                    "summary": {"total": 1, "critical": 0, "high": 1, "medium": 0, "low": 0},
                }

        engine._execute_scan = mock_execute

        schedule = ScanSchedule(
            schedule_id="reg-test",
            name="Regression Test",
            target_url="https://api.example.com",
            schedule_type=ScheduleType.INTERVAL,
            interval_seconds=3600,
        )

        # Run 3 scans
        for _ in range(3):
            await engine.run_scheduled_scan(schedule)

        # Check regression tracker
        # Note: Current implementation only tracks findings from delta.new_findings
        # Scan 1 findings are not tracked (no previous scan to compare)
        # Scan 2: XSS is new (tracked, occurrences=1)
        # Scan 3: SQLi is new compared to scan 2 (tracked, occurrences=1)
        regressions = engine.regression_tracker.get_regressions()
        sqli_reg = next((r for r in regressions if r.evidence.get("type") == "SQLi"), None)
        
        assert sqli_reg is not None
        # First time tracked (from scan 3), so occurrences = 1
        assert sqli_reg.occurrences == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])