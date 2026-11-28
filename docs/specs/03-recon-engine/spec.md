# 03 — Advanced Reconnaissance Engine

**Status:** additive. **Depends on:** 02, existing `discovery/`, `verify/resolver.py`.
**Preserves:** passive/active scan modes, rate limits, resume.

## 1. Purpose
Expand discovery from subdomain enumeration into a multi-source recon engine covering network and technology discovery, with provenance for every asset.

## 2. Scope
In: subdomain enum, CT analysis, DNS enum, historical assets, vhost discovery, cloud discovery, ASN mapping; IP discovery, port/service/banner (opt-in); framework/CMS/server/JS/cloud detection.
Out: brute-force credential attacks; destructive scans.

## 3. Data model
- `recon_sources`: id, kind, query, result_count, started_at, finished_at, status.
- `recon_results`: source_id, asset_id, confidence, raw JSON.
- `ip_assets`: ip, asn, org, ports JSON, services JSON, observed_at.
- `tech_hits`: asset_id, technology, version, source, confidence.

## 4. Interfaces
CLI: `recon run --program --mode passive|active|full`, `recon sources`, `recon import`.
API: `/api/recon/jobs`, `/api/recon/results`.
Config: `recon.port_scan` default false; `recon.rate` bounded by global limiter.

## 5. Workflow
Source plugins run in parallel → results normalized to assets → confidence merged → tech enrichment → provenance recorded.

## 6. Source plugins
Passive: CT logs (crt.sh), DNS history (passive feeds), search/cache import, archive URLs. Active: wordlist, permutation, vhost, ASN→IP, port scan (nmap-compatible output import or internal connect scan), banner grab, TLS SNI.
Every result stores source + timestamp; conflicting results keep all with confidence.

## 7. Evidence
Recon job manifest, raw JSON per source, diff between runs.

## 8. Security
Port scan only when `authorization.ports=true`; default top-20 TCP connect with rate cap; no UDP amplification. Egress guard applies.

## 9. Tests
Unit: source normalization, confidence merge, ASN mapping, port parse. Integration: passive run → assets; active run with mock server.

## 10. Acceptance
A run produces a provenance-backed asset set and a reproducible job manifest; disabled sources never execute.

## 11. Integration
`discovery/` plugins; `verify/resolver.py` for DNS; `platform/queue.py` for jobs.

## 12. Non-goals
No exploitation; no external paid APIs without credentials.
