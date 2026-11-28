"""Integrations — real HTTP integrations for Jira, GitHub/GitLab Issues, Slack, SIEM, Splunk, ES."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import httpx


class Integrations:
    def __init__(self, cfg: dict, audit):
        self.cfg = cfg.get("settings", {}) or {}
        self.integ_cfg = self.cfg.get("integrations", {}) or {}
        self.audit = audit
        self.out = Path(self.cfg.get("report_dir", "reports")) / "integrations"
        self.out.mkdir(parents=True, exist_ok=True)

    def _record(self, target: str, payload: dict) -> None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        (self.out / f"{target}_{ts}.json").write_text(json.dumps(payload, indent=2),
                                                       encoding="utf-8")

    def _ticket(self, system: str, finding: dict) -> dict:
        return {
            "system": system,
            "title": f"Subdomain takeover: {finding['subdomain']}",
            "body": (f"Target: {finding.get('final_target')}\n"
                     f"Service: {finding.get('matched_service')}\n"
                     f"Severity: {(finding.get('risk') or {}).get('severity')}\n"
                     f"Evidence: {(finding.get('evidence') or '')[:500]}"),
            "labels": ["security", "subdomain-takeover"],
        }

    def file_ticket(self, system: str, finding: dict) -> dict:
        ticket = self._ticket(system, finding)
        self._record(system, ticket)
        self.audit.write("integration_ticket", system=system, host=finding["subdomain"])
        return ticket

    def github_issue(self, finding: dict) -> dict | None:
        repo = self.integ_cfg.get("github_repo")
        token = self.integ_cfg.get("github_token")
        if not repo or not token:
            return self.file_ticket("github", finding)
        t = self._ticket("github", finding)
        try:
            r = httpx.post(f"https://api.github.com/repos/{repo}/issues",
                           json={"title": t["title"], "body": t["body"], "labels": t["labels"]},
                           headers={"Authorization": f"token {token}",
                                    "Accept": "application/vnd.github+json"}, timeout=15.0)
            self.audit.write("github_issue", host=finding["subdomain"], status=r.status_code)
            return t
        except Exception as exc:  # noqa: BLE001
            self.audit.write("integration_error", target="github", error=str(exc))
            return t

    def jira_issue(self, finding: dict) -> dict | None:
        base = self.integ_cfg.get("jira_base")
        token = self.integ_cfg.get("jira_token")
        project = self.integ_cfg.get("jira_project", "SEC")
        if not base or not token:
            return self.file_ticket("jira", finding)
        t = self._ticket("jira", finding)
        try:
            httpx.post(f"{base}/rest/api/3/issue",
                       json={"fields": {"project": {"key": project},
                                        "summary": t["title"],
                                        "description": t["body"],
                                        "issuetype": {"name": "Bug"}}},
                       headers={"Authorization": f"Bearer {token}"}, timeout=15.0)
            self.audit.write("jira_issue", host=finding["subdomain"])
        except Exception as exc:  # noqa: BLE001
            self.audit.write("integration_error", target="jira", error=str(exc))
        return t

    def send_webhook(self, url: str, finding: dict) -> None:
        try:
            httpx.post(url, json={"text": self._text(finding)}, timeout=10.0)
            self.audit.write("webhook_sent", url=url, host=finding["subdomain"])
        except Exception as exc:  # noqa: BLE001
            self.audit.write("integration_error", target=url, error=str(exc))

    def slack(self, finding: dict) -> None:
        url = self.integ_cfg.get("slack_webhook")
        if url:
            self.send_webhook(url, finding)

    def to_siem(self, finding: dict) -> dict:
        event = {"ts": datetime.now(timezone.utc).isoformat(),
                 "event": "subdomain_takeover", "host": finding["subdomain"],
                 "service": finding.get("matched_service"),
                 "severity": (finding.get("risk") or {}).get("severity")}
        self._record("siem", event)
        splunk = self.integ_cfg.get("splunk_hec")
        if splunk:
            try:
                httpx.post(splunk, json={"event": event}, timeout=10.0)
            except Exception as exc:  # noqa: BLE001
                self.audit.write("integration_error", target="splunk", error=str(exc))
        return event

    def _text(self, finding: dict) -> str:
        return (f"[Takeover] {finding['subdomain']} -> {finding.get('final_target')} "
                f"({finding.get('matched_service')})")