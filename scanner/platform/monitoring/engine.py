import asyncio
import time
import json
import hashlib
import smtplib
import ssl
from dataclasses import dataclass, field
from typing import Any
from enum import Enum
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import httpx
from rich.console import Console
from croniter import croniter

console = Console()


class ScheduleType(Enum):
    CRON = "cron"
    INTERVAL = "interval"
    WEBHOOK = "webhook"
    MANUAL = "manual"


class NotificationChannel(Enum):
    EMAIL = "email"
    WEBHOOK = "webhook"
    SLACK = "slack"
    TEAMS = "teams"
    CONSOLE = "console"


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class ScheduleConfig:
    schedule_id: str
    name: str
    schedule_type: ScheduleType
    cron_expression: str | None = None
    interval_seconds: int | None = None
    target_url: str = ""
    scan_config: dict = field(default_factory=dict)
    enabled: bool = True
    last_run: float | None = None
    next_run: float | None = None
    created_at: float = field(default_factory=time.time)
    metadata: dict = field(default_factory=dict)


@dataclass
class ScanSchedule:
    schedule_id: str
    name: str
    schedule_type: ScheduleType
    cron_expression: str | None = None
    interval_seconds: int | None = None
    target_url: str = ""
    scan_config: dict = field(default_factory=dict)
    enabled: bool = True
    last_run: float | None = None
    next_run: float | None = None
    run_count: int = 0
    metadata: dict = field(default_factory=dict)


@dataclass
class FindingDelta:
    scan_id: str
    previous_scan_id: str | None
    new_findings: list[dict] = field(default_factory=list)
    resolved_findings: list[dict] = field(default_factory=list)
    changed_findings: list[dict] = field(default_factory=list)
    unchanged_findings: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


@dataclass
class NotificationConfig:
    channel: NotificationChannel
    config: dict = field(default_factory=dict)
    severity_filter: list[Severity] = field(default_factory=lambda: list(Severity))
    enabled: bool = True


@dataclass
class FindingRegression:
    finding_id: str
    finding_hash: str
    first_seen: float
    last_seen: float
    occurrences: int
    status: str
    evidence: dict = field(default_factory=dict)


class ScanScheduler:
    def __init__(self):
        self.schedules: dict[str, ScanSchedule] = {}
        self.running = False
        self._task: asyncio.Task | None = None

    def add_schedule(self, schedule: ScanSchedule) -> None:
        self.schedules[schedule.schedule_id] = schedule
        self._calculate_next_run(schedule)

    def remove_schedule(self, schedule_id: str) -> bool:
        if schedule_id in self.schedules:
            del self.schedules[schedule_id]
            return True
        return False

    def get_schedule(self, schedule_id: str) -> ScanSchedule | None:
        return self.schedules.get(schedule_id)

    def list_schedules(self) -> list[ScanSchedule]:
        return list(self.schedules.values())

    def _calculate_next_run(self, schedule: ScanSchedule) -> None:
        now = time.time()
        if schedule.schedule_type == ScheduleType.CRON and schedule.cron_expression:
            try:
                cron = croniter(schedule.cron_expression, datetime.fromtimestamp(now))
                schedule.next_run = cron.get_next(datetime).timestamp()
            except Exception:
                schedule.next_run = now + 3600
        elif schedule.schedule_type == ScheduleType.INTERVAL and schedule.interval_seconds:
            schedule.next_run = (schedule.last_run or now) + schedule.interval_seconds
        else:
            schedule.next_run = now + 3600

    async def start(self, engine: "MonitoringEngine") -> None:
        if self.running:
            return
        self.running = True
        self._task = asyncio.create_task(self._run_loop(engine))

    async def stop(self) -> None:
        self.running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _run_loop(self, engine: "MonitoringEngine") -> None:
        while self.running:
            now = time.time()
            for schedule in self.schedules.values():
                if not schedule.enabled:
                    continue
                if schedule.next_run and schedule.next_run <= now:
                    await self._execute_schedule(schedule, engine)
            await asyncio.sleep(10)

    async def _execute_schedule(self, schedule: ScanSchedule, engine: "MonitoringEngine") -> None:
        try:
            schedule.last_run = time.time()
            schedule.run_count += 1
            result = await engine.run_scheduled_scan(schedule)
            console.print(f"[green]Scheduled scan {schedule.name} completed[/green]")
        except Exception as e:
            console.print(f"[red]Scheduled scan {schedule.name} failed: {e}[/red]")
        finally:
            self._calculate_next_run(schedule)


class FindingRegressionTracker:
    def __init__(self, db_path: str | None = None):
        self.db_path = db_path
        self.regressions: dict[str, FindingRegression] = {}
        self._load_from_db()

    def _load_from_db(self) -> None:
        pass

    def _save_to_db(self) -> None:
        pass

    def track_finding(self, finding: dict) -> FindingRegression:
        finding_hash = self._hash_finding(finding)
        if finding_hash in self.regressions:
            reg = self.regressions[finding_hash]
            reg.last_seen = time.time()
            reg.occurrences += 1
        else:
            reg = FindingRegression(
                finding_id=finding.get("id", finding_hash),
                finding_hash=finding_hash,
                first_seen=time.time(),
                last_seen=time.time(),
                occurrences=1,
                status="open",
                evidence=finding,
            )
            self.regressions[finding_hash] = reg
        self._save_to_db()
        return reg

    def check_regression(self, finding: dict) -> FindingRegression | None:
        finding_hash = self._hash_finding(finding)
        return self.regressions.get(finding_hash)

    def get_regressions(self, since: float | None = None) -> list[FindingRegression]:
        results = list(self.regressions.values())
        if since:
            results = [r for r in results if r.last_seen >= since]
        return sorted(results, key=lambda x: x.last_seen, reverse=True)

    def _hash_finding(self, finding: dict) -> str:
        key_parts = [
            finding.get("type", ""),
            finding.get("endpoint", ""),
            finding.get("parameter", ""),
            str(finding.get("payload", "")),
        ]
        return hashlib.sha256("|".join(key_parts).encode()).hexdigest()[:16]


class DeltaReporter:
    def __init__(self, tracker: FindingRegressionTracker):
        self.tracker = tracker

    def compare_scans(self, current_scan: dict, previous_scan: dict | None) -> FindingDelta:
        current_findings = current_scan.get("findings", [])
        previous_findings = previous_scan.get("findings", []) if previous_scan else []

        current_hashes = {self.tracker._hash_finding(f): f for f in current_findings}
        previous_hashes = {self.tracker._hash_finding(f): f for f in previous_findings}

        new = []
        resolved = []
        changed = []
        unchanged = []

        for h, f in current_hashes.items():
            if h not in previous_hashes:
                new.append(f)
            else:
                prev = previous_hashes[h]
                if self._finding_changed(f, prev):
                    changed.append({"current": f, "previous": prev})
                else:
                    unchanged.append(f)

        for h, f in previous_hashes.items():
            if h not in current_hashes:
                resolved.append(f)

        delta = FindingDelta(
            scan_id=current_scan.get("scan_id", ""),
            previous_scan_id=previous_scan.get("scan_id") if previous_scan else None,
            new_findings=new,
            resolved_findings=resolved,
            changed_findings=changed,
            unchanged_findings=unchanged,
        )

        delta.summary = {
            "total_current": len(current_findings),
            "total_previous": len(previous_findings),
            "new": len(new),
            "resolved": len(resolved),
            "changed": len(changed),
            "unchanged": len(unchanged),
        }

        return delta

    def _finding_changed(self, current: dict, previous: dict) -> bool:
        fields = ["severity", "status", "evidence", "confidence"]
        return any(current.get(f) != previous.get(f) for f in fields)

    def generate_report(self, delta: FindingDelta) -> str:
        lines = [
            f"# Delta Report for Scan {delta.scan_id}",
            f"Previous Scan: {delta.previous_scan_id or 'None'}",
            f"Timestamp: {datetime.fromtimestamp(delta.timestamp).isoformat()}",
            "",
            "## Summary",
            f"- New Findings: {delta.summary.get('new', 0)}",
            f"- Resolved Findings: {delta.summary.get('resolved', 0)}",
            f"- Changed Findings: {delta.summary.get('changed', 0)}",
            f"- Unchanged Findings: {delta.summary.get('unchanged', 0)}",
            "",
        ]

        if delta.new_findings:
            lines.append("## New Findings")
            for f in delta.new_findings[:10]:
                lines.append(f"- {f.get('type', 'Unknown')}: {f.get('endpoint', 'N/A')} [{f.get('severity', 'info')}]")

        if delta.resolved_findings:
            lines.append("\n## Resolved Findings")
            for f in delta.resolved_findings[:10]:
                lines.append(f"- {f.get('type', 'Unknown')}: {f.get('endpoint', 'N/A')}")

        if delta.changed_findings:
            lines.append("\n## Changed Findings")
            for c in delta.changed_findings[:10]:
                lines.append(f"- {c['current'].get('type', 'Unknown')}: {c['current'].get('endpoint', 'N/A')}")

        return "\n".join(lines)


class NotificationEngine:
    def __init__(self):
        self.channels: list[NotificationConfig] = []
        self.templates: dict[str, str] = {}

    def add_channel(self, config: NotificationConfig) -> None:
        self.channels.append(config)

    def remove_channel(self, channel: NotificationChannel) -> bool:
        for i, c in enumerate(self.channels):
            if c.channel == channel:
                self.channels.pop(i)
                return True
        return False

    async def send_notification(self, title: str, message: str, severity: Severity,
                               metadata: dict | None = None) -> list[dict]:
        results = []
        for channel in self.channels:
            if not channel.enabled:
                continue
            if severity not in channel.severity_filter:
                continue
            try:
                result = await self._send_via_channel(channel, title, message, severity, metadata)
                results.append({"channel": channel.channel.value, "success": True, "result": result})
            except Exception as e:
                results.append({"channel": channel.channel.value, "success": False, "error": str(e)})
        return results

    async def _send_via_channel(self, channel: NotificationConfig, title: str, message: str,
                               severity: Severity, metadata: dict | None) -> dict:
        if channel.channel == NotificationChannel.CONSOLE:
            console.print(f"[{severity.value.upper()}] {title}: {message}")
            return {"output": "console"}

        elif channel.channel == NotificationChannel.EMAIL:
            return await self._send_email(channel, title, message, severity)

        elif channel.channel == NotificationChannel.WEBHOOK:
            return await self._send_webhook(channel, title, message, severity, metadata)

        elif channel.channel == NotificationChannel.SLACK:
            return await self._send_slack(channel, title, message, severity)

        elif channel.channel == NotificationChannel.TEAMS:
            return await self._send_teams(channel, title, message, severity)

        return {"error": "unknown channel"}

    async def _send_email(self, channel: NotificationConfig, title: str, message: str, severity: Severity) -> dict:
        config = channel.config
        smtp_host = config.get("smtp_host")
        smtp_port = config.get("smtp_port", 587)
        username = config.get("username")
        password = config.get("password")
        from_addr = config.get("from_addr")
        to_addrs = config.get("to_addrs", [])

        if not all([smtp_host, username, password, from_addr, to_addrs]):
            raise ValueError("Missing email configuration")

        msg = MIMEMultipart()
        msg["From"] = from_addr
        msg["To"] = ", ".join(to_addrs)
        msg["Subject"] = f"[{severity.value.upper()}] {title}"

        body = f"{message}\n\n---\nScanner Notification Engine"
        msg.attach(MIMEText(body, "plain"))

        context = ssl.create_default_context()
        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.starttls(context=context)
            server.login(username, password)
            server.send_message(msg)

        return {"sent_to": to_addrs}

    async def _send_webhook(self, channel: NotificationConfig, title: str, message: str,
                           severity: Severity, metadata: dict | None) -> dict:
        config = channel.config
        url = config.get("url")
        headers = config.get("headers", {"Content-Type": "application/json"})

        if not url:
            raise ValueError("Missing webhook URL")

        payload = {
            "title": title,
            "message": message,
            "severity": severity.value,
            "timestamp": datetime.utcnow().isoformat(),
            "metadata": metadata or {},
        }

        async with httpx.AsyncClient() as client:
            resp = await client.post(url, json=payload, headers=headers, timeout=10.0)
            resp.raise_for_status()

        return {"status": resp.status_code}

    async def _send_slack(self, channel: NotificationConfig, title: str, message: str, severity: Severity) -> dict:
        config = channel.config
        webhook_url = config.get("webhook_url")
        if not webhook_url:
            raise ValueError("Missing Slack webhook URL")

        color_map = {
            Severity.CRITICAL: "danger",
            Severity.HIGH: "warning",
            Severity.MEDIUM: "#FFA500",
            Severity.LOW: "good",
            Severity.INFO: "#439FE0",
        }

        payload = {
            "attachments": [{
                "color": color_map.get(severity, "good"),
                "title": title,
                "text": message,
                "footer": "Scanner",
                "ts": int(time.time()),
            }]
        }

        async with httpx.AsyncClient() as client:
            resp = await client.post(webhook_url, json=payload, timeout=10.0)
            resp.raise_for_status()

        return {"status": resp.status_code}

    async def _send_teams(self, channel: NotificationConfig, title: str, message: str, severity: Severity) -> dict:
        config = channel.config
        webhook_url = config.get("webhook_url")
        if not webhook_url:
            raise ValueError("Missing Teams webhook URL")

        color_map = {
            Severity.CRITICAL: "FF0000",
            Severity.HIGH: "FFA500",
            Severity.MEDIUM: "FFFF00",
            Severity.LOW: "00FF00",
            Severity.INFO: "0000FF",
        }

        payload = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": color_map.get(severity, "0000FF"),
            "summary": title,
            "sections": [{
                "activityTitle": title,
                "activitySubtitle": f"Severity: {severity.value}",
                "text": message,
                "markdown": True,
            }],
        }

        async with httpx.AsyncClient() as client:
            resp = await client.post(webhook_url, json=payload, timeout=10.0)
            resp.raise_for_status()

        return {"status": resp.status_code}


class MonitoringEngine:
    def __init__(self, db_path: str | None = None):
        self.db_path = db_path
        self.scheduler = ScanScheduler()
        self.regression_tracker = FindingRegressionTracker(db_path)
        self.delta_reporter = DeltaReporter(self.regression_tracker)
        self.notification_engine = NotificationEngine()
        self.scan_history: list[dict] = []

    async def run_scheduled_scan(self, schedule: ScanSchedule) -> dict:
        scan_config = schedule.scan_config.copy()
        scan_config.setdefault("target_url", schedule.target_url)

        result = await self._execute_scan(scan_config)

        scan_record = {
            "scan_id": hashlib.md5(f"{schedule.target_url}{time.time()}".encode()).hexdigest()[:12],
            "schedule_id": schedule.schedule_id,
            "target_url": schedule.target_url,
            "timestamp": time.time(),
            "findings": result.get("findings", []),
            "summary": result.get("summary", {}),
        }

        self.scan_history.append(scan_record)

        if len(self.scan_history) > 1:
            previous = self.scan_history[-2]
            delta = self.delta_reporter.compare_scans(scan_record, previous)

            for finding in delta.new_findings:
                reg = self.regression_tracker.track_finding(finding)
                if reg.occurrences > 1:
                    await self.notification_engine.send_notification(
                        "Finding Regression Detected",
                        f"Finding re-appeared: {finding.get('type')} at {finding.get('endpoint')}",
                        Severity.HIGH,
                        {"finding": finding, "regression": reg.__dict__},
                    )

            if delta.new_findings:
                await self.notification_engine.send_notification(
                    "New Findings Detected",
                    f"{len(delta.new_findings)} new findings in scan {scan_record['scan_id']}",
                    Severity.MEDIUM,
                    {"delta": delta.__dict__},
                )

        return scan_record

    async def _execute_scan(self, config: dict) -> dict:
        await asyncio.sleep(0.1)
        return {
            "findings": [],
            "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
        }

    def get_scan_history(self, limit: int = 100) -> list[dict]:
        return self.scan_history[-limit:]

    def get_delta_report(self, scan_id: str) -> str | None:
        current = next((s for s in self.scan_history if s["scan_id"] == scan_id), None)
        if not current:
            return None
        idx = self.scan_history.index(current)
        previous = self.scan_history[idx - 1] if idx > 0 else None
        delta = self.delta_reporter.compare_scans(current, previous)
        return self.delta_reporter.generate_report(delta)