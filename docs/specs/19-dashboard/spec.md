# 19 — Dashboard Expansion

**Status:** additive. **Depends on:** existing `reporting/web.py`, API.
**Preserves:** current dashboard/API.

## 1. Purpose
Upgrade dashboard to platform UI: overview, programs, assets, recon, endpoints, technologies, APIs, findings, evidence, reports, KB, settings.

## 2. Scope
In: pages, navigation, tables, filters, detail views, role-aware actions.
Out: public internet exposure by default.

## 3. Data model
No new tables; read models over existing data. `dashboard_preferences` optional.

## 4. Interfaces
Web UI at `serve`; API endpoints consumed. CLI remains source of truth.

## 5. Pages
- Overview: programs, assets, findings, risk score, activity.
- Programs, Assets, Recon, Endpoints, Technologies, APIs, Findings, Evidence, Reports, KB, Settings.
Each page supports search/filter/pagination and links to detail.

## 6. Risk score
Program risk = f(asset criticality, finding severity, exposure); explainable.

## 7. Evidence
Dashboard is read-only except role-permitted actions; all actions audited.

## 8. Security
Auth required; RBAC; CSRF; CSP; no secrets in HTML.

## 9. Tests
Unit: route auth, RBAC. Integration: API → page render.

## 10. Acceptance
Researcher can navigate the full platform from the dashboard.

## 11. Integration
All modules.

## 12. Non-goals
No multi-node UI clustering.
