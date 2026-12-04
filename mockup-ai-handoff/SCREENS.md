# Screens — grouped by main tab

## Dashboard  (1 module)

### Dashboard  `<dashboard.html>`
Live program posture and queue state. · charts
Metrics: Assets 1284, Findings 96, Open 61, Queued 7, Workers 4
Result tabs:
- **Latest Findings** — Asset, Severity, Status
- **Queue** — ID, Task, Status, Queue

## Target  (2 modules)

### Target  `<target.html>`
Program, scope rules and target inventory. · primary action **Run Recon**
Result tabs:
- **Programs** — ID, Program, Status
- **Targets** — ID, Target, Type, Criticality
- **Scope Rules** — ID, Type, Target Type, Value

### Assets  `<assets.html>`
Asset inventory and relationships. · primary action **Run Correlation** · relationship graph
Result tabs:
- **All Assets** — Asset, Type, Criticality
- **Network Assets** — Asset, IP, ASN, Organization
- **Applications** — Application, Asset
- **Relationships** — Source, Relation, Target

## Recon  (6 modules)

### Recon  `<recon.html>`
Passive and active reconnaissance results. · primary action **Run Recon**
Result tabs:
- **Passive Discovery** — ID, Kind, Query, Status
- **Active Discovery** — Asset, Source, Confidence
- **DNS** — Asset, Source, Confidence
- **Certificates** — Asset, Source, Confidence
- **Subdomains** — Asset, Source, Confidence
- **Technology Detection** — Asset, Technology, Version

### Discovery  `<discovery.html>`
Subdomain and asset discovery results. · primary action **Run Discovery**
Result tabs:
- **Subdomains** — Host, Service, Status, Last Seen
- **Recon Assets** — Asset, Source, Confidence
- **Discovered Assets** — Asset, Type, Criticality

### DNS  `<dns.html>`
DNS records and certificate intelligence. · primary action **Run DNS Collection**
Result tabs:
- **Records** — Type, Name, Value, TTL
- **Certificates** — Subject, Issuer, Not After

### Technologies  `<technologies.html>`
Detected technology stacks. · primary action **Run Web**
Result tabs:
- **Stacks** — Asset, Technology, Category, Version

### Email Intelligence  `<email.html>`
Mail routing, authentication and metadata. · primary action **Run Email**
Result tabs:
- **Mail Infrastructure** — Domain, Provider, MX, SPF, DMARC
- **Mail Findings** — Domain, Check, Severity, Score
- **Domain Metadata** — Domain, Registrar, Country, ASN
- **WHOIS** — Domain, Registrar, Registrant

### Historical Data  `<historical.html>`
First/last seen web URLs and changes. · primary action **Run Crawl**
Result tabs:
- **Historical URLs** — URL, Method, Status, First Seen, Last Seen

## Attack Surface  (10 modules)

### Attack Surface  `<attack-surface.html>`
Domains, subdomains, applications, APIs and risk. · primary action **Run Correlation** · relationship graph
Result tabs:
- **Domains** — Domain, Type, Criticality
- **Subdomains** — Host, Service, Status
- **Applications** — Application, Asset, Technology
- **APIs** — Method, Path, Auth
- **Technologies** — Asset, Technology, Version
- **Relationships** — Source, Relation, Target
- **Risk Ranking** — ID, Asset, Severity, Score

### Network  `<network.html>`
Ports, services and network exposures. · primary action **Run Network**
Result tabs:
- **Ports** — Asset, IP, Port, Service, Version
- **Services** — Asset, Port, Service, Banner
- **Exposures** — Asset, Type, Severity, Score
- **Network Assets** — Asset, IP, ASN, Organization

### Web Crawler  `<crawler.html>`
Crawl jobs, URLs, endpoints and forms. · primary action **Start Crawl**
Result tabs:
- **URLs** — URL, Method, Status
- **Endpoints** — Method, Path, Auth
- **Parameters** — Name, Location, Value
- **JavaScript** — URL, Size, SHA256
- **Forms** — URL, Method, Action
- **Jobs** — ID, Seed, Status, Pages

### APIs  `<api.html>`
API specs, REST/GraphQL endpoints, and test evidence. · primary action **Run Crawl**
Result tabs:
- **Specifications** — ID, Format, Source, SHA256
- **REST** — Method, Path, Auth, Source
- **GraphQL** — ID, Endpoint, Schema Hash, Types
- **API Tests** — ID, Endpoint, Kind, Status, Timestamp
- **Access Profiles** — ID, Name, Role, User, Scopes
- **Access Tests** — ID, Endpoint, Kind, Status, Timestamp
- **Permission Map** — Endpoint, Role, Method, Allowed, Status

### JavaScript  `<javascript.html>`
JavaScript files and extracted secrets. · primary action **Run Crawl**
Result tabs:
- **Files** — URL, Size, SHA256, Source Map
- **Endpoints** — Method, URL, Line, Confidence
- **Secret Candidates** — Kind, Preview, Entropy, Line
- **Libraries** — Name, Version, Source

### Parameters  `<parameters.html>`
Parameters discovered in URLs and forms. · primary action **Run Crawl**
Result tabs:
- **Parameters** — Name, Location, Value, Source

### GraphQL  `<graphql.html>`
GraphQL endpoint candidates from stored APIs. · primary action **Run Crawl**
Result tabs:
- **GraphQL Endpoints** — Method, Path, Auth, Source
- **Schemas** — ID, Endpoint, Schema Hash, Types, Queries

### Cloud  `<cloud.html>`
Cloud and CDN assets from network records. · primary action **Run Network**
Result tabs:
- **Cloud Assets** — Asset, Cloud, ASN, Organization

### Storage  `<storage.html>`
Storage-related exposures and assets. · primary action **Run Network**
Result tabs:
- **Storage Exposures** — Asset, Type, Severity, Score

### Attack Paths  `<attack-paths.html>`
Relationship graph from stored assets. · primary action **Run Correlation** · relationship graph
Result tabs:
- **Relationship Graph** — Source, Relation, Target
- **Assets** — Asset, Type, Criticality

## Security  (10 modules)

### Security Checks  `<security.html>`
Security check runs, evidence and findings. · primary action **Run All Checks**
Result tabs:
- **Findings** — ID, Title, Asset, Severity, Confidence
- **Evidence** — ID, Check, Asset, Description, Created

### Authentication  `<auth.html>`
Authentication check results. · primary action **Run Auth Check**
Result tabs:
- **Findings** — ID, Title, Asset, Severity, Confidence
- **Evidence** — ID, Check, Asset, Description, Created

### Authorization  `<authz.html>`
Authorization check results. · primary action **Run Authz Check**
Result tabs:
- **Findings** — ID, Title, Asset, Severity, Confidence
- **Evidence** — ID, Check, Asset, Description, Created

### Misconfiguration  `<misconfig.html>`
Misconfiguration check results. · primary action **Run Misconfig Check**
Result tabs:
- **Findings** — ID, Title, Asset, Severity, Confidence
- **Evidence** — ID, Check, Asset, Description, Created

### Information Disclosure  `<disclosure.html>`
Information disclosure check results. · primary action **Run Disclosure Check**
Result tabs:
- **Findings** — ID, Title, Asset, Severity, Confidence
- **Evidence** — ID, Check, Asset, Description, Created

### Headers  `<headers.html>`
Security header check results. · primary action **Run Headers Check**
Result tabs:
- **Findings** — ID, Title, Asset, Severity, Confidence
- **Evidence** — ID, Check, Asset, Description, Created
- **HTTP** — ID, Header, Value, Severity, Rule

### TLS  `<tls.html>`
TLS configuration check results. · primary action **Run TLS Check**
Result tabs:
- **Findings** — ID, Title, Asset, Severity, Confidence
- **Evidence** — ID, Check, Asset, Description, Created

### CSP  `<csp.html>`
Content Security Policy check results. · primary action **Run CSP Check**
Result tabs:
- **Findings** — ID, Title, Asset, Severity, Confidence
- **Evidence** — ID, Check, Asset, Description, Created
- **HTTP** — ID, Header, Value, Severity, Rule

### CORS  `<cors.html>`
Cross-origin resource sharing check results. · primary action **Run CORS Check**
Result tabs:
- **Findings** — ID, Title, Asset, Severity, Confidence
- **Evidence** — ID, Check, Asset, Description, Created

### Takeover  `<takeover.html>`
Takeover candidates and confirmed findings. · primary action **Run Takeover**
Metrics: Candidates 18, Confirmed 4, Service types 6, Last run 2m ago, Scope hosts 1284
Result tabs:
- **Candidates** — Host, Service, Status, Severity
- **Findings** — ID, Asset, Severity, Status

## Findings  (4 modules)

### Findings  `<findings.html>`
Vulnerability and workflow findings.
Result tabs:
- **Findings** — ID, Asset, Service, Severity, Confidence, Status, Assignee, Evidence, Created, Updated

### Evidence  `<evidence.html>`
Central evidence repository.
Result tabs:
- **Evidence** — Kind, Asset, Detail, Source, Created

### Reports  `<reports.html>`
Generated reports and export formats. · primary action **Generate Report**
Result tabs:
- **Reports** — ID, Scan, Format, Path, Created

### Timeline  `<timeline.html>`
Asset and scan timeline.
Result tabs:
- **Timeline** — Asset, Event, Source, Created

## Automation  (2 modules)

### Workers  `<workers.html>`
Worker nodes and queue tasks.
Result tabs:
- **Workers** — Worker, Status, Processed, Failed
- **Tasks** — ID, Task, Queue, Status

### Workflows  `<workflows.html>`
DAG pipelines, runs, schedules and logs. · primary action **Run Pipeline**
Result tabs:
- **Pipelines** — ID, Pipeline, Status, Updated
- **Runs** — ID, Pipeline, Status, Started
- **Schedules** — ID, Pipeline, Cron, Status
- **Logs** — ID, Event, Step, Timestamp

## System  (2 modules)

### Settings  `<settings.html>`
Runtime configuration and RBAC.
Result tabs: none (configuration screen: Configuration / Roles / Users)

### Integrations  `<integrations.html>`
Notification channels, webhooks and provider status.
Result tabs:
- **Connectors** — Integration, Status, Type, Last Check
- **Webhooks** — ID, Endpoint, Event, Status
- **Notification Tests** — ID, Channel, Result, Sent

## Supplementary screens

- `login.html` — Sign-in window: username, password, program, local-console note, audit note
- `setup.html` — First-run setup: database path, program, scope, API key, workers, admin user
- `x-search.html` — Global search dialog: tabs and result list with jump-to-module
- `x-notifications.html` — Notification centre dialog: alerts, severity, timestamps
- `x-history.html` — History dialog: recent actions / HTTP history
- `index.html` — Screen gallery grouped by main tab
