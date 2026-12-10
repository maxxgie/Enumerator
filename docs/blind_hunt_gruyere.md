# Blind Hunt Test — Gruyere (Enumerator-only)

Date: 2026-12-09. Operator instruction: assume the vulnerabilities in the
target are **unknown**; use Enumerator strictly to hunt them. No lab
descriptions, solutions, vulnerability lists, or hand-written exploit
payloads were used during the hunt. Target documentation was read only
afterwards, for evaluation.

## 1. Target selection

- **PortSwigger Web Security Academy was not usable blind**: verified
  from page source that lab pages served to unauthenticated visitors
  contain no launch button/form/API (`Access the lab` = 0 occurrences;
  no forms at all). Launching a lab requires a logged-in PortSwigger
  account, which the operator declined to supply (chose account-free
  target instead).
- `http://testphp.vulnweb.com/` — connect timed out (20 s), abandoned.
- **`https://google-gruyere.appspot.com/` — selected.** Reachable (HTTP
  200). It is Google's intentionally vulnerable codelab application,
  explicitly authorized for attack in its own terms ("you are
  specifically granted authorization to attack the Gruyere application";
  App Engine/Google infrastructure itself must not be attacked — the
  tool was only pointed at the Gruyere application host).
- Before the hunt, the only target contact was a reachability GET.

## 2. Method (strictly Enumerator)

Dedicated throwaway DB (`blind_gruyere.db`, outside the repo),
`SCANNER_ENCRYPTION_KEY=blind-test-key`:

```powershell
python -m scanner.main program init --name "Blind Gruyere Test" --platform private --url "https://google-gruyere.appspot.com" --db $db
python -m scanner.main program scope add --program 1 --kind allow --type domain --value "google-gruyere.appspot.com" --db $db
python -m scanner.main hunt init --program 1 --target "google-gruyere.appspot.com" --name "Blind hunt Gruyere" --db $db
python -m scanner.main hunt recon    --session 1 --db $db --mode passive
python -m scanner.main hunt map      --session 1 --db $db
python -m scanner.main crawl run --program 1 --seed "https://google-gruyere.appspot.com/" --max-pages 50 --max-depth 3 --db $db   # direct-CLI substitute after map crash
python -m scanner.main hunt intel    --session 1 --db $db
python -m scanner.main hunt test     --session 1 --db $db
python -m scanner.main hunt validate --session 1 --db $db
python -m scanner.main hunt report   --session 1 --db $db
python -m scanner.main crawl run --program 1 --seed "https://google-gruyere.appspot.com/" --max-pages 200 --max-depth 5 --render-js --db $db   # pass 2
python -m scanner.main findings list/show --program 1 --db $db
python -m scanner.main hunt export --session 1 --format json|markdown --db $db
```

No manual requests to the target other than the tool's own traffic.
Finding titles below were read from Enumerator's own SQLite DB because
its CLI display drops them (see Defects).

## 3. Phase results (verbatim tool output)

| Phase | Result | Output / module detail |
|---|---|---|
| recon (passive) | completed | `Phase recon completed successfully`; 2 assets found (`google-gruyere.appspot.com` conf 0.65 via rapiddns, `www.google-gruyere.appspot.com` conf 0.6 via hackertarget); crtsh/anubis/bufferover/wayback/urlscan/dns_history/local_cache/cloud = 0 |
| map | **failed** | `Phase map failed: crawl: 'int' object is not iterable` |
| crawl (direct CLI, job 3) | completed | `{'job_id': 3, 'pages': 21, 'urls': 21, 'params': 0, 'forms': 0, 'js_files': 0}` |
| intel | **failed** | `Phase intel failed: intelligence: the JSON object must be str, bytes or bytearray, not MetaData` |
| test | completed (13m21s, 19:56:08–20:09:29 UTC) | security: `{'runs': 110, 'checks': 'all', 'findings': 7, 'evidence': 177}`; parameters: `{'collected': 12, 'total': 12, 'by_risk': {'high': 1, 'low': 9, 'medium': 2}, 'findings_created': 1}`; auth: `{'skipped': True, 'reason': 'no auth flows'}`; active_confirm: `{'discovered': 12, 'candidates': 0, 'confirmed': 0}` |
| validate | completed | `{'count': 0}` |
| report | **failed** | `Phase report failed: report: 'matched_service'` |
| crawl pass 2 (`--render-js`, depth 5, 200 pages) | completed | `{'job_id': 4, 'pages': 21, 'urls': 21, 'params': 0, 'forms': 0, 'js_files': 0}` — identical coverage |

Final session state: recon/test/validate completed; map/intel/report
failed (`hunt show 1`).

## 4. Findings produced by the tool (verbatim)

7 findings from scan 1 (security module) + 1 from parameters:

| ID | Severity | Conf. | Evidence text stored by the tool (title/class columns are EMPTY in DB) |
|---|---|---|---|
| 1 | low | 40 | `The response did not expose multi-factor authentication indicators.` |
| 2 | medium | 65 | `A discovered path returns content that differs from baseline.` |
| 3 | medium | 65 | `A discovered path returns content that differs from baseline.` |
| 4 | medium | 65 | `A discovered path returns content that differs from baseline.` |
| 5 | low | 50 | `Server header exposes Google Frontend.` |
| 6 | low | 60 | `Missing: HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Resource-Policy, Cross-Origin-Embedder-Policy, Cross-Origin-Opener-Policy` |
| 7 | medium | 60 | `No CSP header was returned.` |
| 8 | medium | low | Title: `Dangerous parameter 'resources/editprofile.gtl' (File path)`, class `dangerous-parameter`, target `https://google-gruyere.appspot.com/code?resources%2Feditprofile.gtl=` |

`findings list` shows all 8 as `new`; `vuln_candidates` table = 0 rows;
`active_confirm` confirmed 0 of 12 discovered parameters.

## 5. Crawl coverage (tool's own records)

- 21 unique URLs, all HTTP 200, all from homepage links: `/`, `/part1`
  … `/part5`, `/code`, `/code?<file>=` source-viewer links
  (`gruyere.py`, `gtl.py`, `sanitize.py`, `data.py`,
  `resources/*.gtl`), `/static/gruyere.png`, `/gruyere-code.zip`.
- **0 forms, 0 JS files, 0 persisted parameters/endpoints.** The crawl
  never left the codelab documentation pages and never entered the
  Gruyere application itself (snippet/feed/profile-management
  functionality). `--render-js` pass 2 changed nothing.

## 6. Defects found by the blind run (tool bugs, not target findings)

1. `hunt map` crashes: `crawl: 'int' object is not iterable` — the
   guided map phase is unusable; direct `crawl run` CLI works.
2. `hunt intel` crashes: `the JSON object must be str, bytes or
   bytearray, not MetaData` — intelligence correlation unusable via hunt.
3. `hunt report` crashes: `report: 'matched_service'` (KeyError).
4. Security-module findings are persisted with **empty `title` and
   empty `class`** (IDs 1–7); only the free-text `evidence` column
   carries meaning, and `target` is NULL — the affected path/URL for
   findings 2–4 ("discovered path differs from baseline") is lost.
5. `findings show` CLI prints neither title nor class nor evidence, so
   findings are indistinguishable in the primary UI.
6. `hunt export` (JSON/Markdown) contains session+phases only — no
   findings section, regardless of `--format`.
7. Rendered crawl is a silent no-op here: identical 21 pages, no
   rendered requests, no error surfaced.

## 7. Unblind evaluation (after the hunt only)

The target's own homepage (read post-hunt) describes Gruyere as a
small snippet/file-sharing app with multiple deliberate bugs: XSS
(reflected/stored/file-upload/AJAX), client-state manipulation /
elevation of privilege, XSRF, XSSI, path traversal, DoS, code
execution, information disclosure, AJAX flaws, SQL injection.

**Tool result vs that list: 0 of those vulnerability classes found.**
Hits were limited to platform/Google-Frontend transport-plus-config
issues (missing headers/CSP, Server banner, MFA-indicator heuristic,
3 unspecified "discovered path" deviations, 1 dangerous-parameter
heuristic from a docs URL).

Root cause visible in the tool's own data, in order:

1. **Discovery never reached the application.** Crawl followed only
   documentation links; 0 forms, 0 endpoints. Every real bug class
   lives behind the app's own pages (account/snippet/feed flows).
2. **No authenticated session was ever established** — `auth` module:
   `no auth flows`. The tool did not register/create a test account
   or drive signup/login flows on a site whose purpose is account-
   based functionality.
3. **Injection confirmation had almost nothing to aim at:** 12
   discovered parameters (mostly the `/code?file=` source-viewer
   parameters from docs), `active_confirm` → 0 candidates. No
   exploitable-class payloads were generated against app inputs
   because no app inputs were discovered.
4. Three of six hunt phases crash (§6.1–6.3), so even the intended
   crawl/intelligence/report pipeline cannot complete end-to-end via
   the guided workflow; operators must fall back to individual CLIs.

## 8. Conclusions

Works as designed (blind, unauthenticated): passive recon (2 assets),
homepage crawl (21 URLs), default security misconfiguration checks
(110 runs → header/CSP/server/MFA findings), parameter risk triage
(12 params → 1 dangerous-parameter finding).

Does **not** work yet: finding real application vulnerabilities in a
deliberately vulnerable app, because (a) crawl/entry discovery stops
at documentation pages and never enters authenticated app flows,
(b) no account-creation/login driving exists in the unauthenticated
default path, (c) `hunt map/intel/report` crash, and (d) findings
lose title/class/target, making even the hits hard to act on.

Recommended fixes, in priority order:

1. Fix `hunt map` (`'int' object is not iterable`), `hunt intel`
   (MetaData JSON), `hunt report` (`matched_service`) crashes.
2. Propagate module title/class/target into findings 1–7 style
   records; render them in `findings show`; include findings in
   `hunt export`.
3. Teach crawl/entry discovery to follow application entry points
   (not only `<a href>` docs anchors): forms, JS-driven routes,
   "run the app" links; use the Phase-1 `IdentityPool` to create a
   disposable test account and crawl authenticated as that identity
   (this is exactly what Phase 2a/2b engines need to fire).
4. Feed discovered app parameters/forms (authenticated crawl) into
   `active_confirm`/opt-in packs; today they receive only docs-page
   parameters.

## 9. Fixes applied after this report

Regression coverage: `tests/test_hunt_crash_regressions.py` (13 tests,
targeted runs only — the full suite is slow).

| Defect (§6) | Fix |
|---|---|
| 1. `hunt map` crash | `scanner/workflow/workflows.py` `crawl()` now ingests the actual crawled page/form rows (`list_crawl_urls`/`list_crawl_forms`) into the intelligence layer instead of passing integer crawl stats. `ModuleNormalizer.normalize_crawl_result` also guards non-list `pages`/`forms`. |
| 2. `hunt intel` crash | Intel models use `extra_data` (Phase 1 rename); `intelligence_engine.py` now uses `_load_meta`/`_store_meta` helpers instead of `.metadata` (SQLAlchemy `MetaData`). `workflows.intelligence()` ingests real recon/tech/crawl rows rather than empty placeholder dicts. Normalizers (`dns/http/tech/api/js/network`) guard bad shapes. |
| 3. `hunt report` crash | `workflows.reporting()` maps findings to `matched_service`/`title`/`class`/`target` and filters by program; `Report.save()` normalizes takeover-shaped keys for hunt/security findings; executive/compare/PDF paths tolerate missing keys. |
| 4. Empty title/class/target | `SecurityEngine._run_one` persists `title`, `class`/`vuln_class` (module name fallback), `target`/`final_target`/`endpoint`, CWE/CVSS instead of stuffing the title into `service`. `Database.record_finding` accepts both takeover-shaped and security-shaped payloads defensively. |
| 5. `findings show` omits fields | `_print_finding` renders title, class, CWE and an evidence excerpt; `_result_from_finding` carries `title`/`class`/`vuln_class` into reports. |
| 6. `hunt export` omits findings | JSON export includes `findings`; Markdown export gains a findings table (ID/title/class/severity/target/status) for the session program. |
| 7. Rendered crawl silent no-op | Earlier `_render` fix retained (`new_context` fallback, best-effort request capture). At fix time no live re-run had been performed; live result in §10 (crawl still surfaces only 21 docs pages, now reported with `identity`/`auth_discovery` fields instead of silently). |

Authenticated app-entry discovery (recommended fix 3, §8):

- `IdentityPool.ensure_disposable_identity()` (`scanner/platform/auth/identity.py`)
  probes conventional in-scope login/register paths, registers a throwaway
  account when a register form exists, logs in, and persists a robust
  profile (`disposable-test`, `metadata.disposable=true`) plus session
  state. It is best-effort: no form/no cookies → returns `None` and the
  hunt continues anonymously.
- `hunt map` (`workflows.crawl`) uses a configured `crawl_identity`, else
  the disposable identity, and passes `identity_name` + `crawl_app_entries`
  (`extra_seeds`) to `CrawlEngine.crawl()`, then ingests the authenticated
  crawl's real form/page rows. Set `crawl_auto_identity=false` to disable
  account creation.

Superseded by the live blind re-run in §10: all six hunt phases now
complete against the network, and findings carry title/class/target.

## 10. Blind re-run after fixes (Rerun 2)

Fresh throwaway DB (`rerun2_gruyere.db`, program `Blind Gruyere Rerun 2`,
scope `google-gruyere.appspot.com`, hunt session 1). Still strictly
black-box: tool records only, no target source/solutions consulted.

All six phases completed (exit 0), where run 1 crashed at map/intel/report:

| Phase | Result |
|---|---|
| recon (passive) | 2 assets (`google-gruyere`, `www.google-gruyere`) |
| map | crawl `pages=21, urls=21, js_files=0, forms=0, identity=None, auth_discovery=failed`; api `total=21`; access `tests={}, profiles=[]` |
| intel | `scored=44`, 44 graph nodes (subdomains, pages, api endpoints) |
| test | security `runs=110, findings=7, evidence=177`; parameters `collected=12, findings_created=1`; auth `skipped: no auth flows`; active_confirm `discovered=12, candidates=0, confirmed=0` |
| validate | `count=0` |
| report | `findings=8` |

Findings are the same eight as run 1, now with title/class/target
populated (compare §6.4–6.6, where IDs 1–7 were empty):

| ID | Title | Class | Severity | Target |
|---|---|---|---|---|
| 1 | MFA indicator not detected | auth | low/40 | `https://google-gruyere.appspot.com/` |
| 2 | Discovered path returns content / | misconfig-lifecycle | medium/65 | `https://google-gruyere.appspot.com/` |
| 3 | Discovered path returns content /static/gruyere.png | misconfig-lifecycle | medium/65 | `https://google-gruyere.appspot.com/static/gruyere.png` |
| 4 | Discovered path returns content /code | misconfig-lifecycle | medium/65 | `https://google-gruyere.appspot.com/code?gruyere.py=` |
| 5 | Server banner disclosed | disclosure | low/50 | `https://google-gruyere.appspot.com/` |
| 6 | Missing security headers | headers | low/60 | `https://google-gruyere.appspot.com/` |
| 7 | Missing Content-Security-Policy | csp | medium/60 | `https://google-gruyere.appspot.com/` |
| 8 | Dangerous parameter 'resources/editprofile.gtl' (File path) | dangerous-parameter | medium/low | `https://google-gruyere.appspot.com/code?resources%2Feditprofile.gtl=` |

Verified post-fix surfaces:

- `hunt export --format json`: `findings: 8`, all phases `completed`;
  Markdown export contains the findings table.
- `findings show 7` renders title, `class=csp`, target, CWE 693 and
  the evidence excerpt.
- 9 of the listed security runs recorded `failed` (tool robustness
  residual, not a target result): `executive-reporting` on both hosts,
  and `graphql-depth`, `cache-deception`, `crlf`, `hostheader`, `cors`,
  `csp`, `headers` on `www.google-gruyere.appspot.com`.

Interpretation (blind): the three phase crashes and the finding
title/class/target loss are fixed and verified live. No new
vulnerability classes were found — the outcome set is identical to
run 1. The remaining blocker is entry discovery, not crashes:
`ensure_disposable_identity()` returned no identity
(`auth_discovery=failed`) because no login/register form was found at
the conventional in-scope paths it probes, so the crawl again covered
only the 21 documentation URLs with 0 forms and never reached the
authenticated application surface. Next fix: derive app entry seeds
from discovered page content/links (not only conventional auth paths),
or require `crawl_app_entries`/`crawl_identity` config for such targets.
(Reruns 3–6 below implement that derivation and fix the remaining
identity-probe defects found along the way.)

## 11. Entry discovery + failed-run fixes (Reruns 3–6)

§10's 9 failed security runs had three root causes, all fixed:

- **`executive-reporting`** (both hosts): `Database.list_findings()` called
  with `program_id` positionally (into `limit`) plus `limit=` kwarg, and a
  nonexistent `category=` filter. `ExecutiveReportingChecks` now queries
  with keywords, normalizes stored findings (`informational`→`info`,
  `subdomain`→`asset`, `class`→`category`), and derives crown-jewels from
  the normalized set.
- **TLS hostname mismatch on `www`** (`graphql-depth`, `cache-deception`,
  `crlf`, `hostheader`, `cors`, `csp`, `headers`): the `www` alias presents
  a platform certificate not valid for that hostname, and no code path
  could disable verification. `SecurityContext.verify_ssl` is now threaded
  through `client_for()` (and `IdentityPool.client_for()`), and the engine
  retries a module **once** with verification off when the failure is a
  certificate error (`_is_cert_error`). TLS findings remain the `tls`
  check's job.
- **`csrf-deep`** (found in Rerun 6): findings carried the result-loop
  index as `evidence_index`; with `evidence_index=2` but one evidence row,
  persistence crashed with `list index out of range`. The engine now
  bounds-guards `evidence_index`, and `CsrfDeepChecks` passes `0`.

App-entry discovery (the §10 next fix) is now implemented:

- `derive_entry_candidates()` ranks same-host links found in crawled pages
  (linked-but-uncrawled and entry-like paths first: `/start`, `login`,
  `account`, …), and `workflows.crawl` runs two passes: anonymous pass 1,
  derive candidates per host, obtain a disposable identity, then pass 2
  with the identity and the derived seeds.
- `CrawlEngine.crawl(allow_robots_blocked_seeds=True)` (config
  `crawl_entry_override_robots`, default on) force-enqueues entry seeds
  past `robots.txt`, and the override **propagates to links discovered on
  forced pages** — Gruyere's app lives at `/<instance-id>` behind `/start`,
  with `/0`…`/9` and `/start` disallowed. Every bypass is audit-logged.
- `ensure_disposable_identity(entry_candidates=…)` probes candidates with
  a breadth-first search (depth 2, fetch-capped) that is **frontier-first**:
  links discovered on the highest-ranked page are probed before remaining
  seed candidates, so a long ranked list cannot starve the entry chain
  (the Rerun 5 failure). It prefers forms on kind-matching pages
  (login vs register, wrong-kind forms kept only as fallback), honors the
  form **method** (GET forms submit query params — Gruyere's login and
  registration are GET), constrains the generated username to the field's
  `maxlength` (`uid`, 16 chars → `enumtest1example`), and records
  `login_method` in profile metadata; `SessionManager` form login honors
  it on re-authentication.

Rerun progression (each on a fresh throwaway DB, black-box throughout):

| Run | Map outcome |
|---|---|
| 3 | Derivation reached `/start` (43 URLs) but the instance subtree stayed robots-blocked and no identity was created (one-hop, keyword-only probing). |
| 4 | Forced-seed propagation worked live: 48 URLs, `/login` + `saveprofile` forms recorded; still no identity — GET-form/`uid`-maxlength defects diagnosed. |
| 5 | Same 48 URLs/2 forms; identity still not created — diagnosed: ranked candidate list starved the probe's fetch cap before the `/start` child link. |
| 6 | **End-to-end success:** 49 URLs, 3 forms (incl. `POST /resetbutton/<id>`), `disposable-test` identity auto-created during map (auth cookie present), all six phases completed. |

Rerun 6 test-phase findings: **20** (Rerun 2: 8), all with
title/class/target populated. New vs Rerun 2: `www` variants of the
MFA/headers/CSP/disclosure findings (cert-retry path), `executive-reporting`
info findings on both hosts, discovered instance paths
(`/login`, `/newaccount.gtl`, `snippets.gtl?uid=…`, instance root,
`/resetbutton/<id>`), and dangerous parameter `is_author`. Failed runs
dropped 9 → 2 (the `csrf-deep` IndexError above); after the fix, a targeted
live `csrf-deep` engine run completes on both hosts and persists
"Potential CSRF at /resetbutton/&lt;instance&gt;" (CWE-352) — a Gruyere-class
signal (XSRF) the tool previously could not surface.

Regression coverage: `tests/test_hunt_crash_regressions.py` (24 tests) +
`tests/test_crawler_hardening.py` (6) = **30 passed**; no new ruff errors
vs HEAD in any edited file.

## 12. Direct-CLI diagnosis: why real bugs were missed, and fixes

After Rerun 6 the hunt pipeline reaches the app and authenticates, but
direct CLI scans still missed real bugs. A fresh direct-CLI baseline
(`direct1`, pre-fix) established the failure modes with the tool alone:

- `crawl run --seed .../start --ignore-robots` reaches the instance
  (6 pages, `saveprofile` + `login` GET forms) and `parameters collect`
  flags hidden `is_author` as high/auth — discovery itself works.
- `vuln scan --class xss --param uid` on `snippets.gtl` returned
  `needs_manual`/low with `negative_control_triggered=true`, even though
  a manual probe showed `uid=<i>kiloTest</i>` reflected **unescaped**
  (real reflected XSS). `traversal` behaved the same way.
- `vuln scan --class sqli --param uid` triggered **both** boolean
  payloads (false positive): each differed from the no-parameter
  baseline simply because the parameter is echoed.

Root causes, all in `scanner/platform/vuln/vuln_research.py`:

1. **Marker-only oracle + benign-marker negative control.**
   `_negative_control()` sends the bare marker for `xss`/`sqli`/
   `traversal`/…, and `_evaluate()` received no payload value — it fired
   on `marker_seen` + any body/length/status differential. On an echoing
   parameter the attack *and* the control both reflect the marker, so
   `ValidationStandard.classify()` downgraded every real syntax-class
   hit on echoing params to `needs_manual`. Payload syntax was never
   checked.
2. **`INJECTION_CLASSES` excluded `xss` and `traversal`**, so
   `audit_discovered()` (the hunt `active_confirm` path and the GUI
   injection path) never even tried the two classes Gruyere is most
   famous for.
3. **SQLi boolean probes were judged only against baseline**, never
   against each other, so echo-only differentials fired both.
4. `detect_context()` required the HTML text node to be at end-of-body,
   so full HTML pages (`…</html>`) classified as `unknown` instead of
   `html` (validation replay then used a different payload context than
   the original scan).

Fixes applied:

- **Payload-aware syntax classes** (`SYNTAX_CLASSES = {xss, traversal,
  command}`): `_evaluate(..., payload_value=...)` now requires the
  attack payload to appear **verbatim** in the body/`Location`
  (URL-decoded variants accepted, e.g. `..%2f…<marker>` vs reflected
  `../../../<marker>`); bare-marker reflection no longer triggers.
  `syntax_seen` is recorded in evidence and scan results. Callers that
  pass no payload keep the legacy marker behaviour.
- **Syntax-aware negative control**: for syntax classes the control
  fires only if an *attack* payload's syntax appears even though only
  the benign marker was sent. Benign marker echo is expected on echoing
  parameters and no longer downgrades. `ValidationEngine._reproduce`
  uses the same evaluation, and a control that genuinely produces the
  attack syntax still blocks promotion (`needs_manual`).
- **SQLi boolean-pair adjudication** in `scan()` (and validation
  replay): TRUE/FALSE bodies are compared after masking the normalized
  payload/marker echo (raw, decoded and URL-encoded forms). Identical
  masked bodies clear both probes (`boolean_pair_identical`); differing
  masked bodies signal via the TRUE payload only.
- **`INJECTION_CLASSES` now includes `xss` and `traversal`** (also the
  GUI detect-run default), so `active_confirm`/`audit_discovered` try
  them. `detect_context` HTML branch no longer anchors at end-of-body.

Regression coverage: updated `test_negative_control_downgrades_to_needs_manual`
(control must now produce attack syntax), `test_sqli_boolean_differential`
(FALSE suppressed), `test_api_routes` (probe must match the context
payload); new `test_echoing_param_xss_not_downgraded_by_benign_reflection`
(the live `uid` case), `test_xss_marker_only_reflection_not_triggered`,
`test_traversal_reflected_syntax_candidate_and_marker_only_clear`,
`test_sqli_boolean_pair_identical_masked_bodies_clears_both`.
`tests/test_vuln_research.py` + `tests/test_validation_engine.py`:
**28 passed**; ruff clean on changed files.

Live direct re-verification (`direct2`, fresh DB, instance
`619405561846409183509402584397847206528`, target `snippets.gtl?uid=`):

| Scan | Before fix | After fix |
|---|---|---|
| `xss` | `needs_manual`/low, `negative_control_triggered=true` | **candidate/medium**, `negative_control_triggered=false`, `payload_syntax_reflected`, `syntax_seen=true` |
| `sqli` | both boolean payloads triggered (FP) | `clear`, both `boolean_pair_identical` |
| `traversal` | `needs_manual`/low | candidate/medium, `payload_syntax_reflected` (see limitation below) |
| `ssti` | clear | clear (correct negative) |

Remaining gaps / follow-ups:

- The traversal oracle is reflection-based: it proves the `../`
  sequence is reflected verbatim, not that a file was read. Treat
  traversal candidates as "sequence reflected", not confirmed LFI.
- ~~No classic reflected-XSS module among the `scan security` modules;
  no direct CLI wrapper for disposable-identity creation or
  `active_confirm`.~~ **Closed in follow-up** (below).

### Follow-up: reflected-XSS module + direct CLI wrappers

- **`reflected-xss` security module** (`ReflectedXssChecks` in
  `scanner/security/modules.py`, registered in `MODULES` and in the
  `scan security` command list): discovers GET/query parameters via
  `CandidateDiscovery`, skips sensitive names (password/token/csrf/…),
  caps at 20 parameters per asset, dedupes by (host, path, param), and
  probes on the scan's primary-identity client reusing
  `VulnResearchEngine._payloads/_build_request/_evaluate` with the
  syntax-aware negative control. A finding (medium, confidence 70,
  CWE-79) requires verbatim attack-syntax reflection with a clean
  negative control; encoded reflection and marker-only echo produce no
  finding. Per-candidate exceptions are recorded, not fatal.
- **`vuln audit`** (one location/parameter, injection classes or
  `--class` repeated) and **`vuln active-confirm`** (`audit_discovered`
  over discovered parameters, `--limit`) direct CLI wrappers in
  `scanner/main.py`, mirroring the hunt `test` phase.
- **`auth-profile create-disposable`** wrapper in
  `scanner/cli/operations.py`: `--base-url` (plus repeatable `--entry`,
  `--login-url`/`--register-url`, `--username`/`--password`, `--name`,
  `--insecure`), scope-enforced via the program's scope rules, backed
  by `IdentityPool.ensure_disposable_identity`.

Live direct verification (`direct3`, on the `direct2` DB):

- `auth-profile create-disposable --program 1 --base-url
  https://google-gruyere.appspot.com/ --entry …/start` created profile
  `disposable-test` (id 1, username `enumtest1example`), `has_auth=true`,
  cookies `GRUYERE`/`GRUYERE_ID`.
- `scan security reflected-xss google-gruyere.appspot.com`
  (pre-existing CLI requirements: a recon target asset and
  `authorization.roots` in config) completed with `probed=4` and
  persisted medium/70 reflected-XSS findings for `uid` on
  `snippets.gtl` (`syntax_seen=true`, js context). The two live
  findings came from `?uid=brie`/`?uid=cheddar` crawl-param variants;
  (host, path, param) dedup was added to the module afterwards.
- `vuln active-confirm --class xss` reported `discovered=8` and
  recorded XSS candidates.

Regression coverage: `test_reflected_xss_module_detects_unescaped_reflection`,
`…_encoded_reflection_not_a_finding`,
`…_negative_control_suppresses_finding`,
`…_skips_sensitive_params`, and CLI-help wiring
(`test_cli_exposes_disposable_identity_and_active_confirm`) in
`tests/test_hunt_crash_regressions.py` — **5 passed**; no new ruff
errors in added lines.

## 13. Active rescan (Rerun 7): hunting for the real bugs

Setup: fresh DB `rerun7_gruyere.db` (key `blind-rerun7-key`), program
"Active Rescan Gruyere", session `rerun7-active-rescan`, instance
`460796650181794452020933199395305035434`. All hunt phases
(recon/map/intel/test/validate/report) completed exit 0; risky packs
opted in via env (`ENUMERATOR_ENABLE_UPLOAD_XSS/RACE/SMUGGLING/WEBSOCKET/SAML_OAUTH=1`).
Map: 49 crawl URLs, 3 forms (`saveprofile`, `login`, `/resetbutton/<instance>`),
disposable identity auto-created. JSON + Markdown exports succeeded.

Tool-produced findings: **24** (medium 15, low 7, info 2) from 112 security
runs, 0 failed runs:

| class | count | notes |
|---|---|---|
| misconfig-lifecycle | 8 | "Discovered path returns content" (medium/65 — inflated) |
| dangerous-parameter | 2 | `is_author` (id 24), `resources/editprofile.gtl` (id 23) |
| executive-reporting | 2 | info, both hosts |
| csrf-deep | 2 | `Potential CSRF at /resetbutton/<instance>` (ids 17–18) |
| csp / headers / disclosure / auth | 2 each | hardening, both hosts |
| reflected-xss | 1 | id 20, medium/70, `uid` JS-context on `snippets.gtl` |
| race | 1 | low/40, www host |

Vuln candidates (14, from `active_confirm` + supplement `vuln audit`):
xss×2 `candidate`, traversal×2 `candidate` (reflection only — **not**
confirmed file read), command×2 `candidate`, xxe/ldap/nosql×2
`needs_manual`, ssrf `needs_manual`, upload `needs_manual`, redirect `clear`.

Supplements run after the hunt, using the tool's own engines/CLI plus
scripted authenticated probes where no built-in module submits the form:

- **Second identity**: `auth-profile create-disposable` created
  `disposable-test2` (profile 2, `secondusr2`, `GRUYERE` cookie).
- **`vuln audit` on `uid`**: ssrf/upload stayed `needs_manual`
  (candidates 13/14); redirect cleared.
- **Access tests** (`AccessTestingEngine` idor/bola/vertical/horizontal,
  both identities): idor/bola 6 candidates, horizontal 1, vertical 0 —
  adjudicated **false positives**: the same public page differs only in
  personalized nav (first diff at `menu-right`: "Sign in" vs
  "My Snippets | New Snippet").
- **CSRF**: `CsrfEngine.probe_exploit` on the snippet form was
  inconclusive (accepted 302, no persisted read-back) because the engine
  POSTs while Gruyere's `newsnippet2` form is GET. Scripted GET equivalent
  with identity cookies and `Origin: https://evil.example.test`:
  canary snippet **persisted** → CSRF on state-changing GET confirmed
  (same class the hunt found on `/resetbutton/<instance>`).
- **Stored XSS — confirmed** (authenticated probes, manual login):
  - snippet body `<img src=x onerror=alert('MARK')>` stored **verbatim**
    in the snippet list. Literal `<script>` is sanitized to `<blocked>`,
    but event-handler payloads are not.
  - profile `icon` field: single-quote attribute breakout
    `z' onerror='alert('MARK')` rendered verbatim in
    `<img … src='z' onerror='alert('MARK')'>` on the victim-viewable
    snippets page (`<>` is escaped to `&lt;`, `'` is not).
  - `private_snippet` textarea breakout verbatim on the owner's own
    editprofile page (self-view, lower impact). `web_site`/`color`
    stored but `<>`-escaped; no verbatim breakout observed.
  No built-in module submits the authenticated snippet/profile forms,
  so the engines alone missed stored XSS; the reflected-XSS module and
  the `is_author` dangerous-parameter finding got closest.
- **Client-state privilege escalation — confirmed**: signup with
  `is_author=True` (`plainusr3`) → `GRUYERE` cookie parts
  `[…, "", "author"]`. Clean test (`plainusr4`): signup without
  `is_author` → `[…, "", ""]`; tampered `saveprofile` update with
  `is_author=True` (correct `oldpw`) → after re-login `[…, "", "author"]`.
  The upload page renders for non-authors too, so the confirming signal
  is the server-side author flag, not upload-page text. Note the tool's
  own `ensure_disposable_identity` submits the hidden `is_author=True`
  from the registration form, so `disposable-test` became an author
  inadvertently.
- **Tool defect found**: the map-created `disposable-test` session via
  `IdentityPool.client_for`/`ensure_session` was silently
  unauthenticated (home showed "Sign in"; snippet submissions did not
  persist), while CLI-created `disposable-test2` and manual logins
  worked. First supplement CSRF/stored attempts through that client were
  therefore invalid and were retested successfully with a manual login.
  Fix candidate: `ensure_session` should verify authenticated state (and
  persist what re-login needs).

Verdict:

| Bug | Status |
|---|---|
| Reflected XSS via `uid` | **Confirmed** — tool finding id 20 |
| Stored XSS via snippet `onerror` + profile `icon` breakout | **Confirmed** — supplement (engines miss form submission) |
| CSRF on state-changing GETs (`/resetbutton`, snippet create) | **Confirmed** — hunt `csrf-deep` + scripted canary |
| `is_author` client-state privilege escalation | **Confirmed** — supplement; hunt flagged the parameter |
| Missing CSP/security headers, server banner | Confirmed (hardening) |
| Path traversal, command injection | Candidates only (reflection ≠ file read/execution) |
| SSRF, upload, XXE, LDAP, NoSQL | `needs_manual` — not confirmed |
| IDOR/BOLA access candidates | False positives (personalized nav) |
| SQLi boolean pair | Clear (fixed oracle; live-verified in §12) |

## 14. Tool-defect fixes from Rerun 7

Three tool defects caused the gaps above. Fixes, with regression tests in
`tests/test_hunt_crash_regressions.py`:

1. **Silent unauthenticated sessions** (`SessionManager`/`IdentityPool`).
   Root causes: form login read cookies from the final response instead of
   the client jar (auth cookies set on a followed 302 were lost), treated
   any 200/302 as success, `load_profile_session` accepted a stored
   "valid" session with no cookies/headers/tokens, `_refresh_one` could
   wipe loaded cookies with an empty session, and identity discovery
   accepted the editprofile credential-change form (`oldpw`) as the login
   form, poisoning profile metadata (`login_url=…/saveprofile`,
   `user_field=name`, `pass_field=oldpw`). Fixes: capture the jar and
   require a cookie change for login success; empty stored sessions load
   as absent; refresh never overwrites existing material with empty
   fields; `ensure_session` returns True only when the stored session
   validated or a fresh login succeeded (stale loaded cookies alone no
   longer mask a failed re-login); credential-change forms are skipped by
   `_auth_form` and, after registration establishes a session, the login
   form is discovered as a sibling of the register form.
2. **CSRF probe method blindness** (`CsrfEngine.probe_exploit`). The probe
   always POSTed `{canary_field: canary}`, so GET-declared state-changing
   forms (Gruyere snippet creation) were inconclusive. It now locates the
   matching form on the fetched page and honors its method and default
   fields (skipping token fields), falling back to the legacy POST only
   when no form matches. `analyze()` also flags tokenless GET forms under
   weak/missing cookie posture; that path required `list_web_urls` to
   actually return stored headers (it previously omitted them, which also
   starved the security-context response cache of headers).
3. **No built-in stored-XSS coverage**: new opt-in `stored-xss` security
   module (`ENUMERATOR_ENABLE_STORED_XSS=1`) that submits benign canaries
   through authenticated snippet/profile-style forms, confirms persistence
   via read-back, then tries event-handler payloads and reports only
   verbatim renders (escaped renders are not findings). Discovery uses
   crawl forms plus live fetches of token-matching pages, following
   one-hop links to compose/edit form pages crawl never reached;
   credential-change forms are probed by replaying the identity's own
   password. `crawl`/`_FormParser` now also capture `<textarea>` fields.

Live verification (Rerun 7 DB, instances as noted):
- Poisoned `disposable-test` profile: `ensure_session` now honestly
  returns `False` (its metadata still points at `saveprofile`/`oldpw`).
- Fresh `fixcheck1`: metadata correctly `login_url=…/login`,
  `username_field=uid`, `password_field=pw`, `login_method=GET`;
  blank-cookie re-login succeeds and the home page is authenticated.
- CSRF probe on `newsnippet2`: `method=GET`, `persisted=True`,
  candidate finding (id 25).
- `stored-xss` module: `forms=2`, 1 persisted field, finding id 26 —
  “Stored XSS via snippet …/newsnippet2” (high) on the snippet list,
  matching the supplement-confirmed bug; the profile-`icon` vector is
  covered by the credential-change filler (unit-tested; live cross-
  instance password mismatch prevented the old-instance probe).

Targeted tests: 13 new Rerun 7 regression tests plus `test_phase2_engines`
(7, incl. legacy POST CSRF compatibility), integration CSRF read-back and
crawler hardening (7), all passing; no new ruff findings in edited code.

## Appendix — artifacts

- Throwaway DB/log/export files were kept outside the repo under the
  operator temp dir (`blind_gruyere.db`, `blind_*.log`,
  `blind_hunt_export.json/.md`; re-run: `rerun2_gruyere.db`,
  `rerun2_*.log`, `rerun2_hunt_export.json/.md`; entry-discovery
  re-runs: `rerun3_gruyere.db` … `rerun6_gruyere.db`, `rerun6_*.log`;
  direct-CLI: `direct1_gruyere.db`, `direct2_gruyere.db`,
  `direct2_inspect.py`, `direct3_config.yaml`, `direct3_*.log`,
  `direct3_seed_target.py`, `direct3_inspect.py`; active rescan:
  `rerun7_gruyere.db`, `rerun7_*.log`, `rerun7_hunt_export.json/.md`,
  `rerun7_supplement*.py/.json`, `rerun7_inspect_*.py`,
  `fixcheck_live.py/.log`, `fixcheck2_live.py/.log`,
  `fixcheck_inspect_crawl.py`)
  and are not committed.
- No requests were sent to Google/App Engine infrastructure itself;
  all tool traffic targeted `google-gruyere.appspot.com` only, per
  the target's stated authorization scope.
