# 15 — Bugcrowd Report Generation System

**Status:** additive. **Depends on:** 13, 14.
**Preserves:** existing report formats (md/pdf/html/json/csv/sarif/xml).

## 1. Purpose
Generate professional, platform-ready vulnerability reports with title, summary, affected asset, description, steps, PoC, evidence, impact, severity reasoning, remediation.

## 2. Scope
In: Bugcrowd-style report, templates, evidence embedding, export md/pdf/html/json.
Out: automatic submission.

## 3. Data model
- `reports`: id, finding_id, format, template, path, sha256, created_at.
- `report_templates`: name, version, body Jinja.

## 4. Interfaces
CLI: `report generate --finding --format`, `report template list`.
API: `/api/reports`.
Config: `report.default_format`, `report.include_evidence` default true.

## 5. Workflow
Finding + evidence → template render → redaction → output → hash → attach.

## 6. Template sections
Title, summary, affected asset, description, steps to reproduce, PoC, evidence, impact, severity reasoning (CVSS), remediation. Bugcrowd VRT category included.

## 7. Evidence
Embedded sanitized evidence; file manifest.

## 8. Security
Redaction before render; no secrets; RBAC.

## 9. Tests
Unit: template render, redaction, format. Integration: finding → PDF/HTML.

## 10. Acceptance
Report is submission-ready and reproducible from finding + evidence.

## 11. Integration
Findings 13; evidence 14; dashboard 19.

## 12. Non-goals
No submission API; no vendor contact.
