# Architecture

## Component diagram

```mermaid
flowchart LR
  CLI[CLI main.py] --> Scope[scope.py]
  CLI --> Discovery[discovery.py]
  Discovery --> Resolver[resolver.py]
  Resolver --> Queue[queue.py]
  Queue --> Verifier[verifier.py]
  Verifier --> TLS[tls.py]
  Verifier --> Shots[screenshots.py]
  Verifier --> Risk[risk.py]
  Risk --> Report[report.py]
  Risk --> DB[db.py]
  DB --> API[api.py]
  DB --> Web[web.py]
  DB --> Worker[worker.py]
  Monitor[monitor.py] --> Alerts[alerts.py]
  Auth[auth.py] --> DB
  Ops[ops.py] --> DB
```

## Data flow

```mermaid
sequenceDiagram
  participant U as Operator
  participant C as CLI
  participant D as Discovery
  participant V as Verifier
  participant R as Report
  participant B as DB
  U->>C: scan example.com --passive
  C->>C: scope.enforce (legal gate)
  C->>D: discover
  D-->>C: names
  C->>V: verify candidates
  V-->>C: findings + risk
  C->>R: save (7 formats)
  C->>B: persist domains/scans/findings
  C-->>U: summary
```

## Deployment

```mermaid
flowchart TB
  Ingress[Ingress/Service] --> Pod1[scanner pod]
  Ingress --> Pod2[scanner pod]
  Pod1 --> PVC[(reports PVC)]
  Pod2 --> PVC
  Pod1 --> DB[(PostgreSQL/SQLite)]
  Pod2 --> DB
  Worker1[worker] --> DB
  Worker2[worker] --> DB
```