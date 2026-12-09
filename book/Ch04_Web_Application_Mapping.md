# Chapter 4: Web Application Mapping

## Phase Overview

- **When**: Day 2-3 - After active recon (Chapter 3) identifies HTTP endpoints
- **Prerequisites**: HTTP endpoints in database, tech stack known, auth profiles for logged-in areas
- **Time**: 60-180 minutes (crawling is the bottleneck)
- **Deliverables**:
  - Complete URL map (1000s of URLs)
  - JavaScript file inventory with analysis
  - API endpoint catalog (REST, GraphQL, gRPC)
  - Client-side attack surface (forms, inputs, storage)
  - Authentication boundaries mapped
  - All stored for Chapter 5-7 vuln testing

> **🔗 Handoff**: Consumes HTTP endpoints from Chapter 3. Feeds Chapter 5 (vuln scanning), Chapter 6 (client-side), Chapter 7 (business logic), Chapter 8 (browser automation).

---

## 4.1 Quick Reference Table

| Task | Command | Input | Output |
|------|---------|-------|--------|
| Web crawl | `intelligence crawl` | Seed URL | URLs, endpoints, JS files |
| JS analysis | `js analyze` | JS files | Endpoints, secrets, frameworks |
| JS endpoints | `js endpoints` | JS files | API endpoints from JS |
| JS secrets | `js secrets` | JS files | API keys, tokens, credentials |
| API discovery | `intelligence apis` | Crawl + JS | REST/GraphQL endpoints |
| Import OpenAPI | `intelligence apis --openapi` | Spec file | API endpoints |
| CSP analysis | `clientside csp` | Target URL | CSP policy breakdown |
| Prototype pollution | `clientside prototype-pollution` | Target URL | PP sinks |
| DOM XSS | `clientside dom-xss` | Target URL | XSS sinks |
| PostMessage | `clientside postmessage` | Target URL | Message handlers |
| Template injection | `clientside template-injection` | Target URL | Template engines |
| Storage analysis | `clientside storage` | Target URL | LocalStorage, IndexedDB |
| Service Worker | `clientside sw` | Target URL | SW registrations |
| WASM analysis | `clientside wasm` | Target URL | WASM modules |
| Workers | `clientside workers` | Target URL | Web Workers |

---

## 4.2 Web Crawling

### Basic Crawl

```bash
enumerator intelligence crawl --program 1 \
  --seed https://examplecorp.com \
  --max-pages 500 \
  --db scanner.db
```

Output:
```
[green]Crawl complete: pages=234 endpoints=1,847 js=89[/green]
```

### Crawl Authenticated Areas

```bash
# Uses auth profile from Chapter 1
enumerator intelligence crawl --program 1 \
  --seed https://app.examplecorp.com/dashboard \
  --max-pages 1000 \
  --db scanner.db
```

**Requires:** Valid auth profile (cookies, tokens) configured for program.

### Crawl Configuration

```yaml
# In config.yaml
settings:
  crawl:
    max_depth: 5              # Link depth
    follow_redirects: true
    respect_robots_txt: false # Set true for polite crawling
    user_agent: "Enumerator/1.0"
    timeout: 30
    max_pages: 1000
    exclude_patterns:
      - ".*\\.pdf$"
      - ".*\\.zip$"
      - "/logout"
      - "/api/health"
```

### What Gets Stored

| Asset Type | Description | Used By |
|------------|-------------|---------|
| `url` | Discovered URLs | Vuln scanning, API discovery |
| `js_file` | JavaScript files | JS analysis, secret hunting |
| `api_endpoint` | API endpoints from HTML/JS | API testing, vuln scanning |
| `form` | HTML forms with inputs | Business logic, client-side |
| `parameter` | URL params, form fields | Parameter analysis, injection |
| `auth_boundary` | Login pages, protected routes | Auth testing |

---

## 4.3 JavaScript Analysis

### Analyze All JS Files

```bash
enumerator js analyze --program 1 --db scanner.db
```

Output:
```
[green]JavaScript analysis complete[/green]
  Files analyzed: 89
  Total endpoints extracted: 1,247
  Secrets found: 3
  Frameworks detected: React, Vue, jQuery, Lodash
```

### Extract API Endpoints from JS

```bash
enumerator js endpoints --program 1 --db scanner.db
```

Output:
```
[green]API endpoints from JavaScript[/green]
  /api/v1/users                 (fetch, GET)
  /api/v1/users/{id}            (fetch, GET)
  /api/v1/users                 (axios, POST)
  /api/v1/auth/login            (fetch, POST)
  /api/v1/auth/refresh          (axios, POST)
  /api/v1/admin/dashboard       (fetch, GET)
  /api/v1/files/upload          (axios, POST)
  /graphql                      (fetch, POST)
  /api/v1/webhooks/stripe       (axios, POST)
  ws://api.examplecorp.com/ws   (WebSocket)
  ...
```

### Find Secrets in JavaScript

```bash
enumerator js secrets --program 1 --db scanner.db
```

Output:
```
[green]Secrets found in JavaScript[/green]
  File: /static/js/main.a1b2c3d4.js
    Type: AWS Access Key
    Match: AKIAIOSFODNN7EXAMPLE
    Context: const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
  
  File: /static/js/vendor.b5c6d7e8.js
    Type: JWT Token
    Match: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
    Context: localStorage.setItem('token', 'eyJhbGc...');
  
  File: /static/js/config.f9e8d7c6.js
    Type: API Key
    Match: sk_live_51H... (Stripe)
    Context: stripeKey: "sk_live_51H..."
```

> **⚡ Pro Tip**: Run `js secrets` **every engagement**. Devs constantly leak keys in build artifacts.

---

## 4.4 API Discovery & Cataloging

### Discover APIs from Crawl + JS

```bash
enumerator intelligence apis --program 1 --db scanner.db
```

Output:
```
[green]API discovery: {"endpoints": 47, "openapi_paths": 0, "graphql": 1}[/green]
```

### Import OpenAPI/Swagger Specification

```bash
# From file
enumerator intelligence apis --program 1 \
  --openapi api-spec.json \
  --db scanner.db

# From URL (downloads and imports)
enumerator intelligence apis --program 1 \
  --openapi https://api.examplecorp.com/openapi.json \
  --db scanner.db
```

Output:
```
[green]API discovery: {"endpoints": 234, "openapi_paths": 234, "graphql": 1}[/green]
```

### List Discovered APIs

```bash
# All API endpoints stored in database
enumerator api list --program 1 --db scanner.db
```

Output:
```
ID   Method   Path                          Source        Auth    Params
1    GET      /api/v1/users                 openapi       Bearer  query:page,limit
2    GET      /api/v1/users/{id}            openapi       Bearer  path:id
3    POST     /api/v1/users                 openapi       Bearer  body:UserCreate
4    POST     /api/v1/auth/login            openapi       None    body:LoginRequest
5    POST     /api/v1/auth/refresh          openapi       Bearer  header:Authorization
6    GET      /api/v1/admin/dashboard       js            Bearer  query:date_range
7    POST     /api/v1/files/upload          js            Bearer  form:file
8    POST     /graphql                      openapi       Bearer  body:GraphQLQuery
```

---

## 4.5 Client-Side Attack Surface Mapping

### Content Security Policy Analysis

```bash
enumerator clientside csp --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]CSP Analysis for https://app.examplecorp.com[/green]
  Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.examplecorp.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' https://fonts.gstatic.com; connect-src 'self' https://api.examplecorp.com wss://api.examplecorp.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
  
  Issues:
    [red]HIGH[/red] script-src allows 'unsafe-inline' - XSS risk
    [yellow]MEDIUM[/yellow] connect-src allows wss:// - WebSocket to api
    [green]GOOD[/green] frame-ancestors 'none' - Clickjacking protection
    [green]GOOD[/green] base-uri 'self' - Base tag injection prevented
    [green]GOOD[/green] form-action 'self' - Form hijacking prevented
  
  Score: 65/100 (Needs improvement)
```

### Prototype Pollution Detection

```bash
enumerator clientside prototype-pollution --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Prototype Pollution Analysis[/green]
  Sinks found: 12
  
  High Confidence:
    Object.assign({}, userInput)                    - /static/js/main.js:234
    $.extend(true, {}, userInput)                   - /static/js/vendor.js:145
    merge(defaultConfig, userConfig)                - /static/js/config.js:67
  
  Medium Confidence:
    Object.keys(userInput).forEach(...)             - /static/js/utils.js:89
    for (key in userInput) { obj[key] = userInput[key] } - /static/js/legacy.js:23
  
  Test Vectors:
    ?__proto__[polluted]=1
    ?constructor[prototype][polluted]=1
    ?__proto__.polluted=1
```

### DOM-Based XSS Sinks

```bash
enumerator clientside dom-xss --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]DOM XSS Analysis[/green]
  Sinks found: 47
  
  Critical (Direct execution):
    element.innerHTML = userInput                   - /app/dashboard:156
    document.write(userInput)                       - /static/js/legacy.js:12
    eval(userInput)                                 - /static/js/analytics.js:45
    new Function(userInput)                         - /static/js/dynamic.js:78
  
  High (jQuery/Framework):
    $(selector).html(userInput)                     - 12 occurrences
    $(selector).append(userInput)                   - 8 occurrences
    element.outerHTML = userInput                   - 3 occurrences
  
  Medium (Attribute/Property):
    element.src = userInput                         - 5 occurrences
    element.href = userInput                        - 3 occurrences
    element.setAttribute('data-x', userInput)       - 7 occurrences
  
  Sources tracked:
    location.hash, location.search, document.referrer,
    window.name, localStorage, sessionStorage,
    postMessage.data, URLSearchParams
```

### PostMessage Handlers

```bash
enumerator clientside postmessage --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]PostMessage Handlers[/green]
  Handlers found: 3
  
  Handler 1: /app/dashboard (line 234)
    Origin check: event.origin === "https://app.examplecorp.com" ✓
    Data validation: JSON.parse with schema ✓
    Actions: updateUI, navigate, fetchData
  
  Handler 2: /static/js/iframe-communicator.js (line 45)
    Origin check: MISSING ✗
    Data validation: None ✗
    Actions: eval, postMessage, DOM manipulation
    [red]HIGH RISK[/red] - No origin validation
  
  Handler 3: /embed/widget (line 12)
    Origin check: event.origin.startsWith("https://") ⚠
    Data validation: Basic type check
    Actions: resize, scroll, notifyParent
```

### Client-Side Template Injection

```bash
enumerator clientside template-injection --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Template Injection Analysis[/green]
  Engines detected: Handlebars, Vue.js, AngularJS
  
  Handlebars (23 templates):
    User input in: {{user.name}}, {{user.bio}}, {{comment.text}}
    Safe: HTML-escaped by default ✓
    Unsafe: {{{user.bio}}} (triple-stash) - 2 occurrences
  
  Vue.js (156 components):
    v-html usage: 3 (user-controlled)
    {{ }} interpolation: Auto-escaped ✓
  
  AngularJS (legacy, 12 templates):
    ng-bind-html: 4 (requires $sce.trustAsHtml)
    [yellow]WARNING[/yellow] AngularJS sandbox bypasses known
```

### Web Storage Analysis

```bash
enumerator clientside storage --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Web Storage Analysis[/green]
  LocalStorage (12 keys):
    auth_token: JWT (exp 2024-02-15) - [yellow]SENSITIVE[/yellow]
    user_prefs: JSON (theme, lang, notifications)
    cart: JSON (items, total) - [yellow]PII[/yellow]
    analytics_consent: boolean
    feature_flags: JSON (beta features)
  
  SessionStorage (5 keys):
    csrf_token: string - [green]GOOD[/green]
    form_draft: JSON (unsaved form data)
    tab_id: string
  
  IndexedDB (2 databases):
    offline_cache: 45MB (service worker)
    user_documents: 12MB (encrypted client-side)
  
  Cookies (8):
    session_id: HttpOnly, Secure, SameSite=Lax ✓
    _ga, _gid: Analytics
    feature_flag_v2: No Secure flag ⚠
```

### Service Worker Security

```bash
enumerator clientside sw --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Service Worker Analysis[/green]
  Registrations: 2
  
  SW 1: /sw.js (scope: /)
    Version: v2.4.1
    Cache strategies: NetworkFirst (API), CacheFirst (static)
    Permissions: push, background-sync
    [yellow]ISSUE[/yellow] No update check interval - stale SW risk
    [green]GOOD[/green] Cache-Control headers respected
  
  SW 2: /admin/sw.js (scope: /admin/)
    Version: v1.0.0
    Cache strategies: StaleWhileRevalidate
    [red]HIGH[/red] Admin scope SW - privileged access risk
    [yellow]ISSUE[/yellow] No navigation preload
```

### WebAssembly Module Analysis

```bash
enumerator clientside wasm --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]WebAssembly Analysis[/green]
  Modules: 3
  
  Module 1: /static/wasm/crypto.wasm (245KB)
    Exports: encrypt, decrypt, sign, verify
    Imports: Math.random, crypto.getRandomValues
    [green]GOOD[/green] No dangerous imports (no eval, no DOM)
  
  Module 2: /static/wasm/image-processor.wasm (1.2MB)
    Exports: resize, filter, detect_faces
    Imports: WebGL, canvas
    [yellow]INFO[/yellow] Large module - verify integrity
  
  Module 3: /static/wasm/legacy-polyfill.wasm (89KB)
    Exports: polyfill_array, polyfill_object
    [red]HIGH[/red] Modifies global prototypes - prototype pollution risk
```

### Web Workers

```bash
enumerator clientside workers --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Web Workers Analysis[/green]
  Workers: 4
  
  Worker 1: /static/js/worker-search.js
    Type: Dedicated
    Imports: none
    Messages: search, index, cancel
    [green]GOOD[/green] No eval, no dynamic imports
  
  Worker 2: /static/js/worker-analytics.js
    Type: Dedicated
    Imports: /static/js/vendor.js
    Messages: track, batch, flush
    [yellow]INFO[/yellow] Sends to third-party analytics
  
  Worker 3: /static/js/worker-crypto.js
    Type: Dedicated
    Imports: /static/wasm/crypto.wasm
    Messages: encrypt, decrypt, keygen
    [green]GOOD[/green] Crypto operations offloaded
  
  Worker 4: /static/js/worker-sync.js
    Type: Shared
    Messages: sync, conflict, resolve
    [yellow]INFO[/yellow] SharedWorker - cross-tab communication
```

---

## 4.6 Authentication Boundary Mapping

### Identify Auth Boundaries

```bash
# From crawl data - finds login pages, protected routes
enumerator intelligence targets --program 1 --type auth_boundary --db scanner.db
```

Output:
```
  9 auth_boundary  https://app.examplecorp.com/login
  8 auth_boundary  https://app.examplecorp.com/oauth/authorize
  7 auth_boundary  https://api.examplecorp.com/auth/token
  6 auth_boundary  https://sso.examplecorp.com/saml/acs
  5 auth_boundary  https://admin.examplecorp.com/login
```

### Test Auth Boundaries

```bash
# Check which endpoints require auth
enumerator http endpoints --target https://app.examplecorp.com --program 1 --db scanner.db \
  | grep -E "(401|403|302.*login)"
```

---

## 4.7 Complete Web Mapping Workflow

```bash
#!/bin/bash
# web_mapping.sh - Complete web application mapping

PROGRAM=1
DB=scanner.db
TARGET=https://app.examplecorp.com

echo "[+] Web crawl (authenticated)..."
enumerator intelligence crawl --program $PROGRAM --seed $TARGET --max-pages 2000 --db $DB

echo "[+] JavaScript analysis..."
enumerator js analyze --program $PROGRAM --db $DB
enumerator js endpoints --program $PROGRAM --db $DB
enumerator js secrets --program $PROGRAM --db $DB

echo "[+] API discovery..."
enumerator intelligence apis --program $PROGRAM --db $DB

echo "[+] Client-side attack surface..."
enumerator clientside csp --target $TARGET --program $PROGRAM --db $DB
enumerator clientside prototype-pollution --target $TARGET --program $PROGRAM --db $DB
enumerator clientside dom-xss --target $TARGET --program $PROGRAM --db $DB
enumerator clientside postmessage --target $TARGET --program $PROGRAM --db $DB
enumerator clientside template-injection --target $TARGET --program $PROGRAM --db $DB
enumerator clientside storage --target $TARGET --program $PROGRAM --db $DB
enumerator clientside sw --target $TARGET --program $PROGRAM --db $DB
enumerator clientside wasm --target $TARGET --program $PROGRAM --db $DB
enumerator clientside workers --target $TARGET --program $PROGRAM --db $DB

echo "[+] Summary..."
enumerator intelligence targets --program $PROGRAM --db $DB | grep -E "(url|js_file|api_endpoint|form|parameter)"
```

---

## 4.8 Pro Tips & Gotchas

> **⚡ Pro Tip**: Run `js secrets` **before** `js analyze` - secrets often in minified vendor bundles.

> **⚡ Pro Tip**: CSP analysis **requires** the target to send CSP header. If missing, that's a finding itself.

> **⚡ Pro Tip**: `clientside dom-xss` traces **sources to sinks**. Review the data flow, not just sink count.

> **⚠️ Gotcha**: Crawl **respects scope rules**. Subdomains in `--exclude` won't be crawled.

> **⚠️ Gotcha**: Authenticated crawl **needs valid auth profile**. Expired tokens = 401 loops.

> **⚠️ Gotcha**: `js endpoints` finds **relative URLs**. Must resolve against base URL for testing.

> **⚠️ Gotcha**: PostMessage handlers **need origin validation**. Missing = HIGH risk.

> **⚠️ Gotcha**: Service Workers **persist after engagement**. Clear browser data between tests.

> **🔗 Handoff**: Chapter 5 (Vuln Scanning) consumes:
> - All API endpoints → targeted vuln checks
> - JS endpoints → parameter analysis
> - Forms/inputs → injection testing
> - Auth boundaries → authz testing
> - CSP config → CSP bypass attempts
> - Storage data → sensitive data exposure checks