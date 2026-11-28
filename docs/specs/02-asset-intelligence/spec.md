# 02 — Asset Intelligence Platform

**Status:** additive. **Depends on:** 01, existing `risk/assets.py`, `core/db.py`.
**Preserves:** current subdomain/asset inventory and per-scan reports.

## 1. Purpose
Turn the flat asset list into a queryable attack-surface graph with ownership, classification, criticality, relationships, and history.

## 2. Scope
In: domains, subdomains, IPs, DNS history, certificates, cloud/CDN/tech detection, tags, ownership, criticality, relationships, timeline. Asset types: website, API, server, cloud resource, mobile endpoint, dev environment.
Out: active exploitation.

## 3. Data model
- `assets`: id, program_id, type, value, status, first_seen, last_seen, criticality (0-100), owner, tags JSON, metadata JSON.
- `asset_relations`: src_id, dst_id, relation (cname/ip/cert/depends_on/hosts).
- `asset_history`: asset_id, event, payload JSON, created_at.
- `dns_records`: asset_id, type, name, value, ttl, observed_at.
- `certificates`: asset_id, serial, subject, issuer, sans JSON, not_before, not_after, sha256.
- `asset_tags`: asset_id, tag, source.

## 4. Interfaces
CLI: `asset list/show/tag/criticality/relations/history`.
API: `/api/assets`, `/api/assets/{id}/relations`, `/api/assets/{id}/history`.
Dashboard: asset table with filters.

## 5. Workflow
Discovery writes assets → enrichment adds DNS/cert/tech/cloud → relationships link CNAME/IP/dependency → criticality score computed → timeline appended.

## 6. Enrichment rules
- Cloud: AWS/Azure/GCP/OCI/Cloudflare/Fastly from CNAME, IP ranges, cert issuer.
- CDN: CNAME/ASN/header.
- Tech: existing fingerprints + Wappalyzer-style signatures (local, no external calls).
- Criticality: keyword (api/admin/auth), exposure, tech risk, program tier; explainable score.
- Ownership: from program scope + RDAP where available (passive only).

## 7. Evidence
Asset snapshot JSON; cert PEM; DNS zone diff; relationship graph export (JSON/CSV).

## 8. Security
All enrichment passive or in-scope; no port scanning here (module 03). RBAC per program.

## 9. Tests
Unit: criticality scoring, relation dedupe, cert parsing, cloud inference. Integration: scan → assets → relations.

## 10. Acceptance
Every discovered host has type, first/last seen, tags, criticality, and relationships; history is queryable.

## 11. Integration
`risk/assets.py` extended; `core/db.py` schema v5; `reporting` asset pages.

## 12. Non-goals
No network scanning; no ownership claims without evidence.
