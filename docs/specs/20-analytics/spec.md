# 20 — Reporting & Analytics

**Status:** additive. **Depends on:** 13, 02.
**Preserves:** existing metrics/trends.

## 1. Purpose
Research statistics: asset growth, tech trends, finding trends, severity analytics, historical comparisons.

## 2. Scope
In: time-series metrics, aggregates, comparisons, exports.
Out: ML predictions.

## 3. Data model
- `analytics_daily`: date, program_id, assets, findings, confirmed, risk_score.
- `analytics_tech`: date, technology, count.
- `analytics_severity`: date, severity, count.

## 4. Interfaces
CLI: `analytics summary/trend/export`.
API: `/api/analytics`.
Dashboard: charts.

## 5. Workflow
Nightly/inline aggregation → store daily rows → query ranges → export CSV/JSON.

## 6. Metrics
Assets by type, findings by severity/class, confirmation rate, mean time to confirm, tech adoption, program risk trend.

## 7. Evidence
Aggregates reproducible from raw tables.

## 8. Security
RBAC; no PII in analytics.

## 9. Tests
Unit: aggregation, trend, export. Integration: seeded data.

## 10. Acceptance
Dashboard shows accurate trends and exports.

## 11. Integration
Dashboard 19; reports 15.

## 12. Non-goals
No external BI.
