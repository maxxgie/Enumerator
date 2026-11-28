# Phase 4 Specification — What Will Be Built

**Status:** Planned (not yet implemented).
**Depends on:** Phase 3 (planned).
**Theme:** Platform. Turn the CLI engine into a multi-user, API-driven, database-backed platform with dashboard, visualization, enterprise features, integrations, AI, and high availability — the SaaS/enterprise product.

---

## 1. Goals

- Add a **REST API** with authentication, API keys, and webhooks.
- Add a **database system** (domains, subdomains, DNS, results, findings, evidence, fingerprints, users, reports, notifications).
- Add a **dashboard** with charts, trends, distributions, scan history.
- Add **visualization**: DNS/CNAME/asset graphs, timeline, risk heatmap, attack surface map.
- Add **auth & security**: users, RBAC, admin panel, API key mgmt, encryption, credential storage, sessions.
- Add **enterprise**: multi-user, orgs, teams, projects, permissions, compliance reporting, ownership workflow, ticket integration.
- Add **integrations**: Jira, GitHub/GitLab Issues, Slack, SIEM, Splunk, Elasticsearch.
- Add **AI**: finding explanations, remediation, risk prediction, report summaries, attack surface analysis, prioritization.
- Add **distributed scanning**, **HA**, **backup/restore**, **auto-updates**, **version management**, **API docs**.

## 2. Non-Goals

- None — this completes the catalog.

---

## 3. Feature Set

### 3.1 API system (`api.py`)
- FastAPI REST API: scan/results/asset/reporting endpoints; API-key auth; webhook support; OpenAPI docs.

### 3.2 Database system (`db.py` — new)
- SQLAlchemy models + migrations for all entities (domains, subdomains, DNS, results, findings, evidence, fingerprints, users, reports, notifications). Migrate file-backed Phase 3 stores to DB.

### 3.3 Dashboard (`web/`)
- Overview, scan/finding statistics, risk + asset charts, vulnerability trends, provider + severity distribution, scan history.

### 3.4 Visualization (`web/`)
- DNS relationship graph, CNAME chain viz, asset relationship graph, timeline, risk heatmap, attack surface map.

### 3.5 Auth & security (`auth.py`)
- User accounts, RBAC, admin panel, API key management, data encryption, secure credential storage, session management (audit log already from Phase 1).

### 3.6 Enterprise (`auth.py`, `orgs.py`)
- Multi-user, multiple organizations, team collaboration, multiple projects, user permissions, compliance reporting, asset ownership workflow, ticket integration.

### 3.7 Integrations (`integrations.py` — new)
- Jira, GitHub Issues, GitLab Issues, Slack, SIEM, Splunk, Elasticsearch (file findings/tickets).

### 3.8 AI intelligence (`ai.py`)
- AI finding explanations, remediation suggestions, risk prediction, automated report summaries, attack surface analysis, finding prioritization (LLM-backed, optional).

### 3.9 Notifications completion (`notify.py`)
- Microsoft Teams, SIEM notifications (email/Slack/Discord/webhook done in Phase 3).

### 3.10 Distributed + product (`scanner/`)
- Distributed scanning support (worker coordination), high availability, backup/restore, automatic updates, version management, performance monitoring, error reporting, documentation system.

---

## 4. New / Changed Files

```
scanner/
├── api.py            # NEW — FastAPI REST API
├── db.py             # NEW — SQLAlchemy models + migrations
├── auth.py           # NEW — users, RBAC, API keys, sessions
├── orgs.py           # NEW — orgs/teams/projects/permissions
├── integrations.py   # NEW — Jira/GitHub/GitLab/SIEM/Splunk/ES
├── ai.py             # NEW — AI features
├── notify.py         # EDIT — Teams, SIEM
├── monitor.py        # EDIT — distributed scheduling
└── main.py           # EDIT
web/                  # NEW — dashboard + visualization
migrations/           # NEW — DB migrations
Dockerfile            # EDIT — HA, compose
```

---

## 5. Acceptance Criteria

- REST API authenticates with API keys; scan/results/assets/reports endpoints return correct data; OpenAPI docs render.
- DB persists all entities across restarts; Phase 3 file stores migrated.
- Dashboard shows live stats, charts, distributions, history.
- Visualizations render DNS/CNAME/asset graphs, timeline, heatmap, attack surface map.
- RBAC enforces role permissions; admin panel manages users/keys.
- Multi-org/team/project isolation verified.
- Integrations file tickets/alerts to Jira/GitHub/Slack/SIEM (mock endpoints).
- AI summaries/explanations/prioritization produced for findings.
- Distributed scan runs across 2+ workers; HA + backup/restore + auto-update verified.
- All Phase 1–3 tests still pass.

---

## 6. Build Order

1. `db.py` + migrations.
2. `auth.py` + `orgs.py` (RBAC, multi-tenant).
3. `api.py` (REST + keys + webhooks + docs).
4. `web/` dashboard + visualization.
5. `integrations.py` + `notify.py` completion.
6. `ai.py`.
7. Distributed scanning + HA + backup/restore + auto-update.

## 7. Catalog Coverage

Completes the remaining catalog: 14.1 (distributed), 14.14 (dashboard), 14.16 (API), 14.17 (DB), 14.19 (auth/security), 14.21 (enterprise), 14.22 (integrations), 14.23 (AI), 14.24 (visualization), 14.26 (HA/backup/auto-update/version mgmt/perf/error reporting/docs). Full Section 14 catalog delivered.