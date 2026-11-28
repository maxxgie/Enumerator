"""Notifications — Slack, Discord, webhook, email on new confirmed vulnerability."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage

import httpx


class Notifier:
    def __init__(self, cfg: dict, audit):
        self.cfg = (cfg.get("settings", {}) or {}).get("notify", {}) or {}
        self.audit = audit

    def _msg(self, finding: dict) -> str:
        sev = (finding.get("risk") or {}).get("severity", "unknown")
        return (f"[Subdomain Takeover] {finding['subdomain']} -> "
                f"{finding.get('final_target')} ({finding.get('matched_service')}, "
                f"{finding['status']}, severity={sev})")

    def notify(self, finding: dict) -> None:
        text = self._msg(finding)
        if self.cfg.get("slack_webhook"):
            self._post(self.cfg["slack_webhook"], {"text": text})
        if self.cfg.get("discord_webhook"):
            self._post(self.cfg["discord_webhook"], {"content": text})
        if self.cfg.get("webhook_url"):
            self._post(self.cfg["webhook_url"], {"text": text})
        if self.cfg.get("email_to") and self.cfg.get("smtp_host"):
            self._email(text)
        self.audit.write("notify", subdomain=finding["subdomain"], channels=list(self.cfg.keys()))

    def _post(self, url: str, payload: dict) -> None:
        try:
            httpx.post(url, json=payload, timeout=10.0)
        except Exception as exc:  # noqa: BLE001
            self.audit.write("notify_error", url=url, error=str(exc))

    def _email(self, text: str) -> None:
        try:
            msg = EmailMessage()
            msg["Subject"] = "Subdomain Takeover Detected"
            msg["From"] = self.cfg.get("smtp_user") or "scanner@local"
            msg["To"] = self.cfg["email_to"]
            msg.set_content(text)
            with smtplib.SMTP(self.cfg["smtp_host"], int(self.cfg.get("smtp_port", 587))) as s:
                if self.cfg.get("smtp_user"):
                    s.starttls()
                    s.login(self.cfg["smtp_user"], self.cfg.get("smtp_pass", ""))
                s.send_message(msg)
        except Exception as exc:  # noqa: BLE001
            self.audit.write("notify_error", channel="email", error=str(exc))