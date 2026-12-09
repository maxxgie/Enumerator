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

## Appendix — artifacts

- Throwaway DB/log/export files were kept outside the repo under the
  operator temp dir (`blind_gruyere.db`, `blind_*.log`,
  `blind_hunt_export.json/.md`) and are not committed.
- No requests were sent to Google/App Engine infrastructure itself;
  all tool traffic targeted `google-gruyere.appspot.com` only, per
  the target's stated authorization scope.
