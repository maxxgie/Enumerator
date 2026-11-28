"""Internal alerting engine (Phase 7) — no external services.

Rule-based generation over scan/monitor results with:
custom rules, severity customization, suppression, grouping, deduplication,
escalation, ownership and analytics. Persists to the ``alerts`` table.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..core.db import Database


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse(ts: str):
    try:
        return datetime.fromisoformat(ts)
    except Exception:  # noqa: BLE001
        return None


class AlertEngine:
    """Rule-based alert generation over scan/monitor results."""

    DEDUP_WINDOW_SECONDS = 300

    def __init__(self, db: Database):
        self.db = db

    # ---- rule management ----
    def create_rule(self, name: str, condition: dict | None = None,
                    severity: str = "medium", group: str = "default",
                    dedup_key: str = "", owner: str | None = None) -> int:
        return self.db.upsert_alert_rule(name, condition, severity, group,
                                         dedup_key, owner)

    def set_suppression(self, name: str, suppressed: bool) -> None:
        self.db.set_alert_rule_suppressed(name, suppressed)

    def rules(self) -> list[dict]:
        return self.db.list_alert_rules()

    # ---- evaluation ----
    def evaluate_event(self, event: dict) -> list[dict]:
        kind = event.get("kind")
        host = event.get("host")
        alerts: list[dict] = []
        if kind in ("new", "reappeared"):
            alerts.append(self._make("new_takeover_risk", "high",
                                     f"Potential takeover target appeared: {host}",
                                     host, {"kind": kind}))
        elif kind == "changed":
            alerts.append(self._make("fingerprint_changed", "medium",
                                     f"Fingerprint changed for {host}", host,
                                     {"kind": kind}))
        return self._process(alerts)

    def evaluate_results(self, results: list[dict]) -> list[dict]:
        alerts: list[dict] = []
        high = [r for r in results
                if r.get("status") == "vulnerable"
                and str(r.get("severity", "")).lower() in ("high", "critical")]
        if high:
            alerts.append(self._make(
                "confirmed_high_severity", "critical",
                f"{len(high)} confirmed high/critical takeover(s)", None,
                {"severity": "high"}))
        return self._process(alerts)

    def _make(self, rule: str, severity: str, message: str,
              host: str | None, match: dict) -> dict:
        return {"rule": rule, "severity": severity, "message": message,
                "host": host, "acknowledged": False, "created_at": _now(),
                "group": "default", "owner": None, "dedup_key": "",
                "_match": match}

    def _matching_rule(self, match: dict) -> dict | None:
        for r in self.db.list_alert_rules():
            cond = r.get("condition") or {}
            if all(match.get(k) == v for k, v in cond.items()):
                return r
        return None

    def _process(self, alerts: list[dict]) -> list[dict]:
        from sqlalchemy import select
        from ..core.db import Alert
        out = []
        for a in alerts:
            rule = self._matching_rule(a.get("_match", {}))
            if rule:
                a["severity"] = rule["severity"]
                a["group"] = rule["group"]
                a["owner"] = rule["owner"]
                a["dedup_key"] = rule["dedup_key"]
                if rule["suppressed"]:
                    continue
            # Deduplication within window.
            if a["dedup_key"]:
                with self.db.session() as s:
                    since = (datetime.now(timezone.utc) - timedelta(
                        seconds=self.DEDUP_WINDOW_SECONDS)).isoformat()
                    dup = s.execute(select(Alert).where(
                        Alert.dedup_key == a["dedup_key"],
                        Alert.created_at >= since)).scalars().first()
                if dup:
                    continue
            a.pop("_match", None)
            out.append(self._persist(a))
        return out

    def _persist(self, alert: dict) -> dict:
        from ..core.db import Alert
        with self.db.session() as s:
            a = Alert(**alert)
            s.add(a)
            s.commit()
            return {"id": a.id, **alert}

    # ---- query / actions ----
    def list_alerts(self, acknowledged: bool | None = None,
                    limit: int = 100) -> list[dict]:
        from sqlalchemy import select
        from ..core.db import Alert
        with self.db.session() as s:
            stmt = select(Alert).order_by(Alert.id.desc()).limit(limit)
            if acknowledged is not None:
                stmt = select(Alert).where(Alert.acknowledged == acknowledged) \
                    .order_by(Alert.id.desc()).limit(limit)
            rows = s.execute(stmt).scalars().all()
            return [{"id": a.id, "rule": a.rule, "severity": a.severity,
                     "message": a.message, "host": a.host,
                     "acknowledged": a.acknowledged, "group": a.group,
                     "owner": a.owner, "created_at": a.created_at}
                    for a in rows]

    def acknowledge(self, alert_id: int) -> bool:
        from ..core.db import Alert
        with self.db.session() as s:
            a = s.get(Alert, alert_id)
            if not a:
                return False
            a.acknowledged = True
            s.commit()
            return True

    def assign(self, alert_id: int, owner: str) -> bool:
        from ..core.db import Alert
        with self.db.session() as s:
            a = s.get(Alert, alert_id)
            if not a:
                return False
            a.owner = owner
            s.commit()
            return True

    def escalate(self, alert_id: int) -> bool:
        from ..core.db import Alert
        with self.db.session() as s:
            a = s.get(Alert, alert_id)
            if not a:
                return False
            a.severity = "critical"
            s.commit()
            return True

    def analytics(self) -> dict:
        from sqlalchemy import select
        from ..core.db import Alert
        by_sev: dict[str, int] = {}
        by_rule: dict[str, int] = {}
        by_group: dict[str, int] = {}
        with self.db.session() as s:
            for a in s.execute(select(Alert)).scalars().all():
                by_sev[a.severity] = by_sev.get(a.severity, 0) + 1
                by_rule[a.rule] = by_rule.get(a.rule, 0) + 1
                by_group[a.group] = by_group.get(a.group, 0) + 1
        return {"total": sum(by_sev.values()), "by_severity": by_sev,
                "by_rule": by_rule, "by_group": by_group}