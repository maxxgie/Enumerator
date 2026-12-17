"""Bidirectional Jira/GitHub finding sync with dedupe keys.

Outbound creation in ``Integrations`` files takeover tickets without
deduplication. This module syncs lifecycle findings both ways:

- **push** — search the tracker for the finding's dedupe label/key
  first (adopting any existing issue), otherwise create exactly one
  issue carrying the marker ``enum-<key>`` (GitHub label) or
  ``[enum-<key>]`` (Jira summary). Re-pushes are no-ops.
- **pull** — fetch the remote issue state; a closed remote walks the
  finding lifecycle to ``fixed`` along valid transitions, a reopened
  remote leaves a comment (the reverse transition is not invented).

Mappings live in a small JSON state file (``tracker_state`` config,
default ``reports/tracker_sync_state.json``) keyed by dedupe key.
Network access goes through an injectable ``httpx`` transport.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx

from ...core.db import Database
from ...risk.findings import FindingWorkflow, WorkflowError

__all__ = ["TrackerSync", "dedupe_key"]

# Lifecycle paths to "fixed" using only valid forward transitions.
_TO_FIXED = {
    "new": ["reviewing", "confirmed", "assigned", "fixed"],
    "reviewing": ["confirmed", "assigned", "fixed"],
    "confirmed": ["assigned", "fixed"],
    "assigned": ["fixed"],
    "in_progress": ["fixed"],
    "fixed": [],
    "verified": [],
    "closed": [],
}


def dedupe_key(program_id: int, finding: dict) -> str:
    """Stable per-finding key: program + class + target."""
    cls = (finding.get("class") or finding.get("vuln_class")
           or finding.get("type") or "unknown")
    target = (finding.get("target") or finding.get("subdomain") or "")
    raw = f"{program_id}:{cls}:{target}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


class TrackerSync:
    def __init__(self, db: Database, program_id: int,
                 cfg: dict | None = None, transport=None, audit=None):
        self.db = db
        self.program_id = program_id
        self.transport = transport
        self.audit = audit
        self.workflow = FindingWorkflow(db)
        cfg = cfg or {}
        integ: dict = {}
        _settings = cfg.get("settings")
        settings = _settings if isinstance(_settings, dict) else {}
        _integrations = settings.get("integrations")
        if isinstance(_integrations, dict):
            integ.update(_integrations)
        if isinstance(cfg.get("integrations"), dict):
            integ.update(cfg["integrations"])
        self.integ = integ
        state = (integ.get("tracker_state")
                 or cfg.get("tracker_state")
                 or "reports/tracker_sync_state.json")
        self.state_path = Path(str(state))
        self._state: dict = {}
        if self.state_path.is_file():
            try:
                loaded = json.loads(
                    self.state_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self._state = loaded
            except Exception:
                self._state = {}

    # -- state ------------------------------------------------------------
    def _save_state(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(self._state, indent=2),
                                   encoding="utf-8")

    def _remember(self, key: str, entry: dict) -> dict:
        self._state[key] = entry
        self._save_state()
        return entry

    def _audit(self, action: str, **kw) -> None:
        if self.audit is not None:
            try:
                self.audit.write(action, **kw)
            except Exception:
                pass

    def _client(self) -> httpx.Client:
        return httpx.Client(transport=self.transport, timeout=15.0)

    # -- payloads -----------------------------------------------------------
    @staticmethod
    def _title(finding: dict) -> str:
        cls = (finding.get("vuln_class") or finding.get("class")
               or finding.get("type") or "finding")
        target = finding.get("target") or finding.get("subdomain") or ""
        return f"[{cls}] {target}".strip()

    @staticmethod
    def _body(finding: dict, key: str) -> str:
        lines = [f"Dedupe key: enum-{key}",
                 f"Severity: {finding.get('severity')}",
                 f"Evidence: {(finding.get('evidence') or '')[:500]}",
                 ("Managed by Enumerator tracker sync; do not edit "
                  "the dedupe marker.")]
        return "\n".join(lines)

    # -- GitHub ---------------------------------------------------------------
    def _gh_headers(self) -> dict:
        return {"Authorization": f"token {self.integ.get('github_token')}",
                "Accept": "application/vnd.github+json"}

    def _gh_search(self, client: httpx.Client, repo: str,
                   key: str) -> dict | None:
        resp = client.get(
            "https://api.github.com/search/issues",
            params={"q": f"repo:{repo} label:enum-{key}"},
            headers=self._gh_headers())
        if resp.status_code != 200:
            return None
        items = (resp.json() or {}).get("items") or []
        if not items:
            return None
        item = items[0]
        return {"system": "github", "external_id": item["number"],
                "url": item.get("html_url", ""), "state": item.get("state"),
                "dedupe_key": key}

    # -- Jira -------------------------------------------------------------------
    def _jira_headers(self) -> dict:
        return {"Authorization": f"Bearer {self.integ.get('jira_token')}",
                "Content-Type": "application/json"}

    def _jira_search(self, client: httpx.Client, base: str,
                     key: str) -> dict | None:
        resp = client.post(
            f"{base}/rest/api/3/search",
            json={"jql": f'summary ~ "enum-{key}"', "maxResults": 1},
            headers=self._jira_headers())
        if resp.status_code != 200:
            return None
        issues = (resp.json() or {}).get("issues") or []
        if not issues:
            return None
        issue_key = issues[0]["key"]
        return {"system": "jira", "external_id": issue_key,
                "url": f"{base}/browse/{issue_key}",
                "state": None, "dedupe_key": key}

    # -- push ---------------------------------------------------------------------
    def push(self, finding_id: int, system: str = "github") -> dict:
        finding = self.workflow.get(finding_id)
        key = dedupe_key(self.program_id, finding)
        marker = f"enum-{key}"
        existing = self._state.get(key)
        if existing:
            return {"status": "exists", "dedupe_key": key, **existing}
        try:
            with self._client() as client:
                if system == "github":
                    repo = self.integ.get("github_repo")
                    if not repo or not self.integ.get("github_token"):
                        return {"status": "not_configured",
                                "detail": "github_repo/github_token unset",
                                "dedupe_key": key}
                    adopted = self._gh_search(client, repo, key)
                    if adopted:
                        adopted["finding_id"] = finding_id
                        self._remember(key, adopted)
                        return {"status": "exists_remote",
                                "dedupe_key": key, **adopted}
                    resp = client.post(
                        f"https://api.github.com/repos/{repo}/issues",
                        json={"title": self._title(finding),
                              "body": self._body(finding, key),
                              "labels": ["security", marker]},
                        headers=self._gh_headers())
                    if resp.status_code not in (200, 201):
                        return {"status": "error",
                                "detail": f"HTTP {resp.status_code}",
                                "dedupe_key": key}
                    data = resp.json() or {}
                    entry = {"system": "github",
                             "external_id": data.get("number"),
                             "url": data.get("html_url", ""),
                             "state": data.get("state"),
                             "dedupe_key": key,
                             "finding_id": finding_id}
                elif system == "jira":
                    base = (self.integ.get("jira_base") or "").rstrip("/")
                    if not base or not self.integ.get("jira_token"):
                        return {"status": "not_configured",
                                "detail": "jira_base/jira_token unset",
                                "dedupe_key": key}
                    adopted = self._jira_search(client, base, key)
                    if adopted:
                        adopted["finding_id"] = finding_id
                        self._remember(key, adopted)
                        return {"status": "exists_remote",
                                "dedupe_key": key, **adopted}
                    resp = client.post(
                        f"{base}/rest/api/3/issue",
                        json={"fields": {
                            "project": {"key": self.integ.get(
                                "jira_project", "SEC")},
                            "summary": f"[{marker}] {self._title(finding)}",
                            "description": self._body(finding, key),
                            "issuetype": {"name": "Bug"}}},
                        headers=self._jira_headers())
                    if resp.status_code not in (200, 201):
                        return {"status": "error",
                                "detail": f"HTTP {resp.status_code}",
                                "dedupe_key": key}
                    data = resp.json() or {}
                    issue_key = data.get("key")
                    entry = {"system": "jira", "external_id": issue_key,
                             "url": f"{base}/browse/{issue_key}",
                             "state": None, "dedupe_key": key,
                             "finding_id": finding_id}
                else:
                    return {"status": "error",
                            "detail": f"unknown system {system!r}",
                            "dedupe_key": key}
        except Exception as exc:
            return {"status": "error", "detail": str(exc),
                    "dedupe_key": key}
        self._remember(key, entry)
        self._audit("tracker_push", system=system,
                    finding_id=finding_id, dedupe_key=key,
                    external_id=entry["external_id"])
        return {"status": "created", "dedupe_key": key, **entry}

    # -- pull ---------------------------------------------------------------------
    def _remote_state(self, client: httpx.Client, entry: dict) -> str | None:
        if entry["system"] == "github":
            repo = self.integ.get("github_repo")
            resp = client.get(
                f"https://api.github.com/repos/{repo}/issues/"
                f"{entry['external_id']}", headers=self._gh_headers())
            if resp.status_code != 200:
                return None
            return (resp.json() or {}).get("state")
        base = (self.integ.get("jira_base") or "").rstrip("/")
        resp = client.get(
            f"{base}/rest/api/3/issue/{entry['external_id']}",
            headers=self._jira_headers())
        if resp.status_code != 200:
            return None
        fields = (resp.json() or {}).get("fields") or {}
        category = (((fields.get("status") or {}).get("statusCategory")
                     or {}).get("key"))
        return "closed" if category == "done" else "open"

    def pull(self, finding_id: int) -> dict:
        finding = self.workflow.get(finding_id)
        key = dedupe_key(self.program_id, finding)
        entry = self._state.get(key)
        if not entry:
            return {"status": "not_synced", "dedupe_key": key,
                    "finding_id": finding_id}
        try:
            with self._client() as client:
                remote = self._remote_state(client, entry)
        except Exception as exc:
            return {"status": "error", "detail": str(exc),
                    "dedupe_key": key, "finding_id": finding_id}
        if remote is None:
            return {"status": "error", "detail": "remote state unavailable",
                    "dedupe_key": key, "finding_id": finding_id}
        applied: dict | None = None
        current = finding.get("workflow_status") or "new"
        if remote == "closed" and current not in ("fixed", "verified",
                                                   "closed"):
            applied = {"from": current}
            for step in _TO_FIXED.get(current, []):
                try:
                    self.workflow.transition(
                        finding_id, step, actor="tracker-sync",
                        note=(f"remote issue closed "
                              f"({entry['system']} "
                              f"{entry['external_id']})"))
                except WorkflowError:
                    break
            applied["to"] = self.workflow.get(finding_id)[
                "workflow_status"]
        elif remote == "open" and current in ("fixed", "verified"):
            self.workflow.comment(
                finding_id, "tracker-sync",
                f"Remote issue reopened ({entry['system']} "
                f"{entry['external_id']}); local state left unchanged "
                f"for manual review.")
            applied = {"comment": True, "from": current}
        entry["state"] = remote
        self._save_state()
        self._audit("tracker_pull", finding_id=finding_id,
                    dedupe_key=key, remote_state=remote)
        return {"status": "ok", "dedupe_key": key,
                "finding_id": finding_id, "remote_state": remote,
                "applied": applied, "url": entry.get("url")}

    def sync(self, finding_ids: list[int], system: str = "github",
             push: bool = True) -> dict:
        results = []
        for finding_id in finding_ids:
            results.append(self.push(finding_id, system) if push
                           else self.pull(finding_id))
        summary = {"pushed": 0, "pulled": 0, "errors": 0}
        for result in results:
            if result.get("status") == "error":
                summary["errors"] += 1
            elif push:
                summary["pushed"] += 1
            else:
                summary["pulled"] += 1
        return {**summary, "results": results}
