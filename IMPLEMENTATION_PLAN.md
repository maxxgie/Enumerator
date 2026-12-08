# Implementation Plan — Enumerator Bug Bounty Platform Enhancement

**Reference:** `VULNERABILITY_COVERAGE_MATRIX.md`  
**Mode:** CLI-only implementation (GUI code preserved)  
**Order:** Strict priority sequence (Critical → High → Medium → Low)  
**Validation:** Each feature must pass ruff, tests, and CLI integration test

---

## Phase 1: CRITICAL — Bug Bounty Blockers (7 items)

### 1.1 Subdomain Permutation/Alteration Engine
**Priority:** CRITICAL #1  
**Effort:** 3-5 days  
**Files:** `scanner/discovery/permutations.py` (new), `scanner/discovery/resolver.py`, `scanner/main.py` (CLI), `scanner/core/db.py` (models)  
**CLI Command:** `asset permute --program <id> --root <domain> [--wordlist <file>] [--tech dnsgen|altdns|both]`  
**Description:** Integrate dnsgen/altdns for ML-based subdomain generation. Critical for comprehensive coverage beyond wordlist brute-force.

**Implementation Steps:**
- [ ] Create `scanner/discovery/permutations.py` with `PermutationEngine` class
- [ ] Add dnsgen integration (Python port or subprocess)
- [ ] Add altdns integration (permutation rules)
- [ ] Add `expand_wildcards` integration for wildcard domains
- [ ] Persist generated subdomains to DB via `record_intel` / new model
- [ ] Add CLI command `asset permute` under `asset` group
- [ ] Add config options: `enable_permutations`, `permutation_tech`, `permutation_wordlist`
- [ ] Unit tests: `tests/test_permutations.py`
- [ ] Integration test with MockTransport

---

### 1.2 NS Delegation Takeover Detection
**Priority:** CRITICAL #2  
**Effort:** 2-3 days  
**Files:** `scanner/verify/verifier.py`, `scanner/verify/fingerprints.py`, `scanner/security/modules.py`  
**CLI Command:** `security run --module takeover-ns --program <id>`  
**Description:** Check NS records for dangling delegations (different from CNAME takeover). High-value bug class.

**Implementation Steps:**
- [ ] Add NS provider hints to `PROVIDER_HINTS` in `fingerprints.py`
- [ ] Add `NSDelegationFingerprint` class in `fingerprints.py`
- [ ] Extend `Verifier.check()` to query NS records and test delegation
- [ ] Add `takeover-ns` security module in `modules.py`
- [ ] Add CLI integration via existing `security run` command
- [ ] Unit tests: `tests/test_ns_takeover.py`

---

### 1.3 Cloud Metadata SSRF Takeover
**Priority:** CRITICAL #3  
**Effort:** 3-4 days  
**Files:** `scanner/security/modules.py` (new module), `scanner/security/packs.py` (new pack `ssrf-metadata`)  
**CLI Command:** `security run --module ssrf-metadata --program <id>`  
**Description:** Detect AWS IMDSv2 (`/latest/meta-data/`), GCP (`/computeMetadata/v1/`), Azure (`/metadata/instance`) via SSRF probes.

**Implementation Steps:**
- [ ] Create `SSRFMetadataChecks` class in `modules.py` (opt-in via `_risky_enabled("SSRF_METADATA")`)
- [ ] Implement payloads for AWS/GCP/Azure metadata endpoints
- [ ] Add OOB verification (DNS/callback)
- [ ] Add `ssrf-metadata` pack in `packs.py`
- [ ] Route through `SecurityContext.cached_get()`
- [ ] Unit tests: `tests/test_ssrf_metadata.py`

---

### 1.4 S3 / Azure Blob / GCS Direct Takeover
**Priority:** CRITICAL #4  
**Effort:** 3-4 days  
**Files:** `scanner/verify/verifier.py`, `scanner/security/packs.py` (new pack `storage-takeover`), `scanner/platform/recon/dns_intel.py`  
**CLI Command:** `security run --pack storage-takeover --program <id>`  
**Description:** Enumerate bucket/blob names from DNS, test direct access (no CNAME needed).

**Implementation Steps:**
- [ ] Add bucket enumeration from DNS (CNAME to s3.amazonaws.com, etc.)
- [ ] Add direct HTTP access tests (HEAD/GET on bucket URL)
- [ ] Add `StorageTakeoverChecks` pack in `packs.py`
- [ ] Integrate with `Verifier` for fingerprint matching
- [ ] Unit tests: `tests/test_storage_takeover.py`

---

### 1.5 Deserialization Detection Pack
**Priority:** CRITICAL #5  
**Effort:** 5-7 days  
**Files:** `scanner/security/packs.py` (new pack `deserialization`), `scanner/security/modules.py` (new module)  
**CLI Command:** `security run --pack deserialization --program <id>`  
**Description:** ysoserial-style payloads for Java/.NET/PHP/Python/Node with OOB verification. Critical for bug bounties.

**Implementation Steps:**
- [ ] Create `DeserializationChecks` pack in `packs.py` (opt-in)
- [ ] Implement payload generators per language/framework:
  - Java: ysoserial gadgets (CommonsCollections, Spring, etc.)
  - .NET: TypeConfuseDelegate, TextFormattingRunProperties, etc.
  - PHP: PHPGGC chains (Laravel, Symfony, Guzzle, etc.)
  - Python: pickle/unpickle, yaml.load, jsonpickle
  - Node: node-serialize, funcster, etc.
- [ ] Add OOB verification (DNS/callback/HTTP)
- [ ] Add WAF bypass techniques (encoding, compression)
- [ ] Unit tests: `tests/test_deserialization.py`

---

### 1.6 OAuth/OIDC Flaw Detection Pack
**Priority:** CRITICAL #6  
**Effort:** 4-5 days  
**Files:** `scanner/security/packs.py` (new pack `oauth-attacks`)  
**CLI Command:** `security run --pack oauth-attacks --program <id>`  
**Description:** PKCE bypass, redirect_uri validation, state parameter, scope escalation, implicit/hybrid flow issues.

**Implementation Steps:**
- [ ] Create `OAuthAttackChecks` pack in `packs.py` (opt-in)
- [ ] Implement test cases:
  - PKCE: missing code_challenge, weak challenge_method
  - redirect_uri: open redirect, path traversal, subdomain takeover
  - state: missing, predictable, not validated
  - scope: escalation, unauthorized scopes granted
  - Implicit/hybrid flow: token leakage in URL fragment
  - Client credentials: confidential client impersonation
- [ ] Add discovery of OAuth endpoints (/.well-known/oauth-authorization-server)
- [ ] Unit tests: `tests/test_oauth_attacks.py`

---

### 1.7 Attack Path Chaining Backend
**Priority:** CRITICAL #7  
**Effort:** 4-6 days  
**Files:** `scanner/platform/attack_paths/` (new), `scanner/core/db.py` (new tables), `scanner/cli/operations.py` (extend `attack_paths`)  
**CLI Command:** `attack-paths build --program <id> [--root <domain>]`  
**Description:** Build directed graph: subdomain → tech → vuln → credential → lateral → crown jewel; persist to DB.

**Implementation Steps:**
- [ ] Create `scanner/platform/attack_paths/` module:
  - `graph.py`: NetworkX-based directed graph
  - `builder.py`: Build from DB intelligence (assets, findings, tech, creds)
  - `scorer.py`: Path criticality scoring
  - `exporter.py`: Export to JSON/GraphML/DOT
- [ ] Add DB models: `AttackPath`, `AttackPathNode`, `AttackPathEdge`
- [ ] Extend `cli/operations.py` attack_paths group
- [ ] Integrate with `IntelStore` and `AssetIntelligenceEngine`
- [ ] Unit tests: `tests/test_attack_paths.py`

---

## Phase 2: HIGH — Significant Coverage Gaps (8 items)

### 2.1 GraphQL Schema Enumeration + Introspection
**Priority:** HIGH #8  
**Effort:** 3-4 days  
**Files:** `scanner/security/packs.py` (extend `graphql-depth`), `scanner/platform/recon/web_intel.py`

### 2.2 OpenAPI/Swagger Spec Discovery + Testing
**Priority:** HIGH #9  
**Effort:** 3-4 days  
**Files:** `scanner/security/packs.py` (extend `openapi-ingest`), new `api-testing` pack

### 2.3 SSRF Depth Pack Enhancement
**Priority:** HIGH #10  
**Effort:** 3-4 days  
**Files:** `scanner/security/packs.py` (extend `ssrf-depth`)

### 2.4 API BOLA/Property-Level Auth Testing
**Priority:** HIGH #11  
**Effort:** 2-3 days  
**Files:** `scanner/security/packs.py` (extend `idor-scale`)

### 2.5 Kubernetes/Docker/Container Registry Exposure
**Priority:** HIGH #12  
**Effort:** 2-3 days  
**Files:** `scanner/platform/network/network_scanner.py`, new `cloud-native` pack

### 2.6 Crown Jewel Identification
**Priority:** HIGH #13  
**Effort:** 3-4 days  
**Files:** `scanner/platform/recon/crown_jewels.py` (new), `scanner/risk/assets.py`

### 2.7 Asset Relationship Graph
**Priority:** HIGH #14  
**Effort:** 3-4 days  
**Files:** `scanner/platform/graph/` (new), `scanner/core/db.py`

### 2.8 Email Provider Subdomain Takeover
**Priority:** HIGH #15  
**Effort:** 2-3 days  
**Files:** `scanner/platform/recon/email_intel.py`, `scanner/verify/fingerprints.py`

---

## Phase 3: MEDIUM — Quality & Workflow (10 items)

### 3.1 DNSSEC Validation
### 3.2 Fast Flux / DGA Detection
### 3.3 CNAME Chain Loop Protection
### 3.4 SSTI Advanced Payloads
### 3.5 Prototype Pollution Detection
### 3.6 Mass Assignment / Rate Limit Bypass
### 3.7 SAML/SSO Vulnerability Testing
### 3.8 WebSocket Security (Enhanced)
### 3.9 DOM-based XSS / postMessage Testing
### 3.10 Executive Reporting / Risk Posture
### 3.11 Multi-tenancy CLI Completion

---

## Phase 4: LOW — Nice to Have (4 items)

### 4.1 Program Templates / Quick-Start
### 4.2 Real-time Collaboration
### 4.3 Bulk Operations / Scripting API
### 4.4 Custom ML Model Training

---

## Implementation Rules

1. **No GUI modifications** — GUI code preserved as-is
2. **CLI-first** — Every feature gets a CLI command
3. **DB persistence** — All findings/intel stored via `Database` methods
4. **Authorization gate** — Active checks respect `require_authorization`
5. **Finding dedup** — Cross-module via `SecurityContext._existing_finding_titles`
6. **HTTP cache** — Route through `SecurityContext.cached_get()`
7. **Risk scoring** — Call `risk_mod.enrich()` on results
8. **Proof engine** — Evaluate via `ProofEngine.evaluate()`
9. **Tests required** — Unit + integration with MockTransport
10. **Ruff clean** — `ruff check .` must pass

---

## Current Sprint: Phase 1, Item 1.1 — Subdomain Permutation Engine

**Start Date:** 2026-12-07  
**Target Completion:** 2026-12-10  
**Status:** IN_PROGRESS