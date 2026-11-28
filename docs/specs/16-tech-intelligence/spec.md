# 16 — Technology Intelligence Engine

**Status:** additive. **Depends on:** 02, 03, 06.
**Preserves:** existing fingerprint DB.

## 1. Purpose
Map frameworks, CMS, servers, libraries, cloud platforms, versions; provide risk and testing recommendations.

## 2. Scope
In: detection, versioning, risk mapping, recommendations, related patterns.
Out: exploit selection.

## 3. Data model
- `technologies`: id, name, category, version, source, confidence.
- `tech_assets`: asset_id, technology_id.
- `tech_rules`: name, category, signature JSON, risk, recommendation.

## 4. Interfaces
CLI: `tech detect --program`, `tech list`.
API: `/api/tech`.
Config: `tech.strict_version` default false.

## 5. Workflow
Signatures from headers/body/JS/cert → normalize → version → risk → recommendations → link assets.

## 6. Rules
Local signature DB (no external API); categories: framework, CMS, server, JS lib, cloud, CDN, database. Each hit has evidence.

## 7. Evidence
Matched header/body/JS snippet and source.

## 8. Security
Passive detection; no version probing beyond in-scope requests.

## 9. Tests
Unit: signatures, version extraction, risk mapping. Integration: fixture pages.

## 10. Acceptance
Assets show technology, version, confidence, risk, recommendation.

## 11. Integration
Assets 02; vuln 10; dashboard 19.

## 12. Non-goals
No CVE database auto-download; no exploit.
