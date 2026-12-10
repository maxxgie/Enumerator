# Deep Detection Phases (1–3c)

What the platform now finds that plain unauthenticated checks could not,
how each engine is invoked, and where the safety gates live. All
write/state-changing probes are opt-in and read-back verified; a WAF block
or a login page is reported as *inconclusive*, never as "not vulnerable".

## Phase 1 — Unified identities

`scanner/platform/auth/identity.py` merges the two auth stores (legacy
`AuthProfile` cookies/storage_state + robust `ScanAuthProfile`
form/header/bearer/cookie/oauth/mfa) into one `IdentityPool`.

- `IdentityPool.list_identities()` / `get(name)` / `get_by_id(id)`
- `ensure_session()` logs in / refreshes via `SessionManager`
  (metadata-configurable form fields, optional TOTP `mfa` step, OAuth
  password-grant token exchange)
- `SecurityContext.identities` in `scanner/security/engine.py`;
  `run_security_checks(..., auth_profile_id=, identity_names=)`
- Authenticated crawl: `crawl(..., identity_name=)` in
  `scanner/platform/crawl/engine.py`; `BrowserAutomationEngine.
  authenticated_crawl(...)` in `scanner/platform/ops/browser_automation.py`

## Phase 2a — Real IDOR / BOLA / BFLA

`scanner/platform/vuln/access_control.py` (`AccessTestingEngine`):
harvests object ids per identity, then replays the *same* target object
with every identity (ownership matrix). Vertical tests flag low-privilege
success on admin-gated functions (BFLA); correct denial is a *negative*.

Wired into the `idor-scale` security module and the `access` hunt phase
(require ≥2 authorized identities; canary/test accounts only).

## Phase 2b — Exploitable CSRF

`scanner/platform/vuln/csrf.py` (`CsrfEngine`, `csrf-deep` module):

- Token/SameSite analysis: state-changing forms/endpoints with no token,
  session-cookie posture (`weak` = `SameSite=None` without `Secure`,
  `missing`, `protected`, `relies_on_token`)
- `probe_exploit(...)`: opt-in tokenless cross-origin canary submission,
  confirmed only when a read-back proves persistence.
  Requires `authorized=True` **and** `csrf.state_changing=true`.

## Phase 2c — Business logic with read-back oracles

`scanner/platform/vuln/business_logic.py` (`BusinessLogicEngine`):

- `run()` scenarios now execute baseline → read-back → tampered → read-back
  and judge the *persisted* state, not the tampered response
- `build_tamper_scenarios()` (price/quantity/coupon/workflow-skip)
- `run_mass_assignment(...)` (privileged fields must persist on read-back)
- `run_race(...)` (concurrent double-apply detection)

Destructive/write variants require `business_logic.state_changing=true`.

## Phase 3a — OOB expansion

`scanner/platform/oob/engine.py`:

- HTTP callbacks accept query-token (`?id=`), JSON-body, and path-token
  (`/<id>/...`) styles
- `DNSListener` (UDP, first label = payload id) and `SMTPListener`
  (envelope RCPT local-part = payload id) alongside HTTP
- `BlindPayloadGenerator.dns_name()` / `generate_dns_payloads()` for
  DNS-only egress (MySQL/MSSQL/XXE)
- `OOBManager.promote_matches()` creates findings for matched payloads
- `oob_doctor()` loopback self-test; CLI: `enumerator oob doctor`,
  `enumerator oob inject --dns-port 5353 --smtp-port 2525`

Requires a publicly reachable callback host for real targets.

## Phase 3b — SAML / OAuth deep probes

`scanner/platform/vuln/saml_oauth.py`:

- `analyze_saml_response()`: multi-assertion/unsigned/expired/audience
  preconditions for signature wrapping
- `build_saml_variants()`: XSW1/XSW2, signature exclusion, NameID/audience/
  expiry tamper, comment injection (byte-preserving string surgery)
- `SamlProbeEngine.probe_variants()`: candidate only on an
  authenticated-session signal without validation errors
- `OAuthProbeEngine`: discovery review (implicit flows, plain-only PKCE,
  `none` client auth, ROPC) + authorize probes whose oracle is the
  `Location` header (attacker `redirect_uri`, code issued despite
  missing/plain PKCE or missing state, implicit token fragment)
- `analyze_id_token()` / `verify_id_token_rs256()`: alg=none, kid
  injection, embedded jwk/jku/x5u, claim hygiene

CLI: `enumerator protocol saml-analyze|saml-probe|oauth-discovery|
oauth-probe|token-analyze`. The legacy `oauth-attacks` pack oracle was
tightened: bare 200/302 responses no longer count as acceptance.
The `saml-oauth-deep` module is opt-in via `ENUMERATOR_ENABLE_SAML_OAUTH=1`.

## Phase 3c — Cloud IAM + K8s RBAC credentialed audit

`scanner/platform/vuln/cloud_audit.py` (`CloudIamAuditEngine`, read-only):

- AWS: SigV4-signed `GetAccountAuthorizationDetails`; wildcard/escalation
  policy analysis, `AdministratorAccess`, stale keys
- GCP: IAM bindings (Owner/Editor, token-creator, public principals)
- Azure: role assignments (Owner/User Access Administrator at scope)
- K8s: Roles/ClusterRoles/Bindings (wildcard, `escalate`/`bind`/
  `impersonate`, Secret read, `pods/exec`, `cluster-admin`, `system:masters`)
- Offline analyzers accept exported files, no network needed

CLI: `enumerator cloud audit-aws|audit-k8s|audit-file`.

## Plugin ingest

`scanner/platform/ops/plugins.py`: `ingest_findings_file()` /
`import_findings()` normalize JSON, JSONL, and SARIF results from other
tools (mobile, firmware, AD, SAST) into Enumerator findings.
CLI: `enumerator findings import --program N --file results.sarif`.

## Verification

Seeded vulnerable-app fixture: `tests/test_integration_hunt_fixture.py`
(cross-user IDOR, BFLA, read-back CSRF, blind SSRF → OOB, SAML XSW).
Engine tests: `tests/test_phase2_engines.py`, `tests/test_oob_listeners.py`,
`tests/test_saml_oauth.py`, `tests/test_cloud_k8s_audit.py`,
`tests/test_access_control.py`.

## Vulnerability research layer

On top of the detection phases, the research layer
(`docs/vulnerability_research_engine.md`) profiles applications from
stored crawl/API data, generates security hypotheses and business-logic
reasoning, plans tests against the engines above, executes controlled
request mutations with differential oracles, and scores finding
confidence from evidence and learned outcomes. CLI:
`enumerator endpoint profile|reasoning`, `enumerator research
build|hypotheses|recommendations|plan|mutations|auth|learn`,
`enumerator findings explain|validate`, `enumerator attack-paths chain`.
Tests: `tests/test_research_engine.py`.
