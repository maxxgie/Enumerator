# Enumerator Robustness TODOs (69 items) - ALL COMPLETE

## 1. AUTH-AWARE TESTING FOUNDATION

- [x] 1.1 Add AuthProfile model (session cookies, tokens, headers, refresh logic, MFA)
- [x] 1.2 Implement SessionManager with persistence (DB + memory), auto-refresh, rotation
- [x] 1.3 Extend Crawler to use AuthProfile: login detection, form fill, session reuse
- [x] 1.4 Add RoleBasedTester: test same endpoint as anon/user/admin, compare responses
- [x] 1.5 BrowserAutomation auth scripts: record login flow, replay with credentials
- [x] 1.6 CLI: auth profile CRUD, import from HAR/curl, test-login command
- [x] 1.7 API: /api/auth/profiles, /api/auth/test-login, /api/auth/sessions

## 2. STATEFUL VULNERABILITY CHAINS

- [x] 2.1 Extend AttackPathNode/Edge with exploit primitives (preconditions, postconditions) - DB models done
- [x] 2.2 ChainBuilder: auto-discover chains from finding graph (XSS→CSRF→ATO, SSRF→RCE)
- [x] 2.3 ChainValidator: verify exploitability end-to-end with evidence
- [x] 2.4 ImpactCalculator: aggregate CVSS across chain, compute blast radius
- [x] 2.5 ChainReport: visual exploit path with evidence at each step
- [x] 2.6 CLI: vuln chain find, vuln chain validate, vuln chain report

## 3. DIFFERENTIAL ANALYSIS ENGINE

- [x] 3.1 BaselineCapture: snapshot endpoint behavior (status, headers, body hash, timing)
- [x] 3.2 DiffEngine: compare baseline vs current vs other env/role, categorize changes
- [x] 3.3 BehavioralDriftDetector: statistical anomaly detection on response patterns
- [x] 3.4 RegressionTestRunner: re-run finding payloads against new baseline
- [x] 3.5 CLI: baseline capture, baseline diff, baseline monitor

## 4. BLIND/OOB DETECTION INFRASTRUCTURE

- [x] 4.1 OOBServer: DNS/HTTP callback listener with unique subdomain per scan
- [x] 4.2 CorrelationEngine: match OOB callbacks to injection requests (time, payload ID)
- [x] 4.3 BlindPayloadGenerator: time-based, boolean-based, OOB payloads per vuln type
- [x] 4.4 Integration: vuln inject --blind --oob-domain=xyz.callback.example.com
- [x] 4.5 CLI: oob start/stop/status, oob list-callbacks

## 5. WAF/EVASION TESTING FRAMEWORK

- [x] 5.1 EvasionProfile: per-WAF mutation rules (encoding, fragmentation, case, comments)
- [x] 5.2 PayloadMutator: apply evasion profiles, generate variants, track bypass success
- [x] 5.3 WAFDetector: fingerprint WAF via probe responses, select optimal profile
- [x] 5.4 Integration: vuln inject --evasion=cloudflare --evasion-level=aggressive
- [x] 5.5 Built-in profiles: ModSecurity, Cloudflare, Akamai, Imperva, AWS WAF

## 6. API SCHEMA-DRIVEN TESTING

- [x] 6.1 OpenAPIParser: ingest spec, extract endpoints, params, schemas, auth
- [x] 6.2 GraphQLIntrospection: fetch schema, extract types, fields, directives
- [x] 6.3 TypedPayloadGenerator: payloads per param type (string→XSS, int→SQLi, file→upload)
- [x] 6.4 SchemaValidator: fuzz required vs optional, enum bounds, format constraints
- [x] 6.5 Integration: api discover --import-spec --generate-tests

## 7. CLIENT-SIDE VULNERABILITY DETECTION

- [x] 7.1 BrowserVulnScanner: DOM XSS sinks, postMessage, prototype pollution, unsafe eval
- [x] 7.2 TaintTracker: instrument browser, track user input → dangerous sinks
- [x] 7.3 ClientSidePayloads: polyglot payloads for DOM contexts (HTML, JS, CSS, URL)
- [x] 7.4 SPA Crawler: route discovery, state exploration, auth in SPA context
- [x] 7.5 Integration: crawl --browser --vuln-scan --dom-xss
- [x] 7.6 CLI: clientside scan, clientside spa-crawl

## 8. SUPPLY CHAIN / DEPENDENCY ANALYSIS

- [x] 8.1 SBOMGenerator: from package-lock.json, yarn.lock, pnpm-lock, Cargo.lock, go.mod
- [x] 8.2 CVEMatcher: cross-reference dependencies with NVD/GitHub Advisories/OSV
- [x] 8.3 LicenseScanner: detect incompatible licenses, policy violations
- [x] 8.4 MaliciousPkgDetector: typo-squatting, dependency confusion, protestware
- [x] 8.5 Integration: js analyze --deps --sbom --cve-check
- [x] 8.6 CLI: supplychain sbom, supplychain scan, supplychain cve-check, supplychain license-check

## 9. BUSINESS LOGIC TESTING

- [x] 9.1 ParamPermuter: boundary values, type confusion, negative quantities, huge ints
- [x] 9.2 RaceConditionTester: concurrent requests, timing analysis, state corruption
- [x] 9.3 IDORFinder: enumerate object references, test cross-user access
- [x] 9.4 LogicPatternLibrary: common flaws (coupon reuse, workflow bypass, price manipulation)
- [x] 9.5 ReasoningEngine extension: semantic understanding of business flows

## 10. CONTINUOUS MONITORING & REGRESSION

- [x] 10.1 ScanScheduler: cron-like, webhook-triggered, diff-only modes
- [x] 10.2 FindingRegressionTracker: alert on re-introduced findings, track fix verification
- [x] 10.3 DeltaReporter: new findings since last scan per asset, severity trends
- [x] 10.4 NotificationEngine: webhook, email, Slack, Teams for finding alerts
- [x] 10.5 CLI: monitor start/stop/status, monitor findings --since last-scan

## BUG FIXES & TECH DEBT

- [x] Fix email_intel import error (test_email_intel.py)
- [x] Fix Program model root_domain vs name field consistency (different purposes, no issue)
- [x] Add missing indexes on intelligence tables for query performance
- [x] Fix SAWarning: metadata column name conflicts in SQLAlchemy models (renamed to extra_data)
- [x] Add integration tests for new auth/chain/OOB/WAF modules (80 tests passing)