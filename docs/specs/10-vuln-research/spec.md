# 10 — Vulnerability Research Modules

**Status:** additive. **Depends on:** 04-09, 12.
**Preserves:** takeover detection as one research module.

## 1. Purpose
Testing-assistance modules for XSS, injection (SQL/command/SSTI/XXE), SSRF, file upload, path traversal, open redirect. Signature-assisted but validation/evidence-driven.

## 2. Scope
In: reflection/context detection, payload assistance, injection indicators, SSRF/upload/traversal/redirect indicators.
Out: automated exploitation; data exfiltration; destructive payloads.

## 3. Data model
- `vuln_candidates`: id, program_id, asset_id, class, location, rule, confidence, status.
- `vuln_payloads`: candidate_id, payload_id, context, result JSON.
- `vuln_evidence`: candidate_id, evidence_id.

## 4. Interfaces
CLI: `vuln scan --program --class xss|sqli|ssti|ssrf|redirect|upload|traversal`, `vuln show`.
API: `/api/vuln/candidates`.
Config: `vuln.payload_level` (safe/balanced), `vuln.max_requests`.

## 5. Workflow
Input from crawler/API/JS → context analysis → safe payload set → request → response analysis → candidate + evidence → validation module 12.

## 6. Classes
- XSS: reflection, context (HTML/attr/JS/URL), encoding, CSP interaction; payload assistance only.
- SQLi: error/boolean/time-safe indicators; no data extraction.
- Command/SSTI/XXE: syntax markers and differential responses; no command execution beyond marker.
- SSRF: URL param, allowlist bypass indicators, callback to authorized collaborator only.
- Upload: content-type/extension checks, metadata; no webshell.
- Traversal: path normalization indicators; no file read beyond marker.
- Open redirect: allowlist bypass with marker domain.
Every candidate requires differential evidence and a negative control.

## 7. Evidence
Request/response, payload, context, marker, timestamps.

## 8. Security
Payload level safe by default; egress guard; no external collaborator unless configured; audit.

## 9. Tests
Unit: context detection, payload selection, differential analysis. Integration: intentionally vulnerable local app.

## 10. Acceptance
Candidates are reproducible, evidence-backed, and never rely on a signature alone.

## 11. Integration
Validation 12; findings 13; browser 11.

## 12. Non-goals
No weaponized payloads; no data theft.
