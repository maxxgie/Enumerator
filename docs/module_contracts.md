# Module Contracts — capability map

Universal Module Contract framework under `scanner/platform/contracts/`.
Contracts are *derived* from existing sources — GUI workspace modules
(`scanner/gui/workspace.MODULES`), workflow stage functions
(`scanner/workflow/workflows.py`), and registered security checks
(`Database.list_security_checks()`) — plus curated overrides, so no
existing module was redesigned to fit the framework.

## Components

| Piece | File | Role |
|---|---|---|
| Contract schema | `model.py` | `ModuleContract`, `InputSpec`, `OutputSpec`, `CONTRACT_VERSION="1"` |
| Platform event bus | `events.py` | `PlatformEventBus` (wildcards, module-scoped unsubscribe, 500-entry ring buffer, handler-exception isolation), `bridge_network_event()` |
| Derivation | `capabilities.py` | Builds builtin contracts from workspace/workflow/security sources; `CURATED` overrides |
| Registry + health | `registry.py` | `ModuleRegistry`, `ensure_builtins()`, job/security-run health merge |
| Knowledge service | `knowledge.py` | `KnowledgeService.contribute/query/snapshot` over existing tables; `attach_intelligence()` Phase-5 seam |
| Finding lifecycle | `lifecycle.py` | `FindingLifecycle.submit/transition/promote` with (vuln_class, location) dedup |
| Planner | `planner.py` | Kosaraju SCC condensation over required-input edges; `plan_modules()`, `plan_stages()` |
| Intelligence layer | `intelligence.py` | `IntelligenceCorrelator` — live bus consumption + bulk snapshot correlation; relationships, hypotheses, ranked recommendations |
| Reasoning coordinator | `reasoning.py` | `AssessmentReasoner.assess()` — known/unknown gaps, ready modules, validation queue; composes `AdaptiveReasoningEngine`, records reasoning decisions |
| Plugin loader | `plugins.py` | Directory discovery of extension modules (`CONTRACT` or `register_contracts(registry)`); per-file error reporting |

Knowledge kinds: asset, host, service, technology, endpoint, api, user,
role, auth_flow, authorization, parameter, javascript, dns_record,
certificate, email, cloud_asset, relationship, observation,
vulnerability, evidence, finding, hypothesis, report, task, configuration.

## Surfaces

- CLI: `enumerator contracts list|show|health|assess|plugins <dir>`, `enumerator knowledge query|contribute|snapshot|history|changes`
- Legacy API: `GET /api/contracts`, `GET /api/contracts/health`, `GET /api/contracts/{name}`, `GET /api/knowledge`, `POST /api/knowledge` (`scan:run`)
- FastAPI: `GET /contracts`, `GET /contracts/health`, `GET /contracts/{name}`, `GET /knowledge`, `POST /knowledge`
- GUI: System → Module Contracts (Modules / Knowledge / Events subtabs)
- Reporting: unified report (`Report.save_unified_report`, GUI generator `unified`) with knowledge/service/technology/finding/candidate/hypothesis/evidence/reasoning sections
- Network: `NetworkScanner._emit` bridges network events onto the platform bus (`service.identified`, `host.discovered`, ...); exposure candidates are submitted through `FindingLifecycle` (`rule=module:network`)
- Workflow: `contract_plan` stage (planner order + ready/gaps over current knowledge); `intelligence` stage bulk-correlates the knowledge snapshot; GUI lifespan attaches the intelligence correlator to the platform bus

## Registered contracts (96)

| Name | Category | Source | Inputs | Outputs | Publishes |
|---|---|---|---|---|---|
| `active-confirm` | assessment | builtin | finding, evidence | finding, evidence | — |
| `api` | collection | builtin | asset, endpoint | api, endpoint | api.discovered, endpoint.discovered, discovery.completed |
| `assets` | analysis | builtin | asset | asset, hypothesis | asset.discovered, hypothesis.generated, analysis.required |
| `attack-paths` | analysis | builtin | asset | asset, hypothesis | asset.discovered, hypothesis.generated, analysis.required |
| `attack-surface` | analysis | builtin | asset, host, service, technology, endpoint, relationship | relationship, hypothesis, finding | hypothesis.generated, analysis.required |
| `auth` | security | builtin | asset | auth_flow, finding, evidence, observation | auth_flow.discovered, finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `authz` | security | builtin | asset | auth_flow, finding, evidence, observation | auth_flow.discovered, finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `biz-logic` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `cache-deception` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `cloud` | collection | builtin | asset, host | cloud_asset, host, relationship | host.discovered, discovery.completed |
| `cms-pack` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `content-discovery` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `contracts` | platform | builtin | asset | observation | — |
| `cors` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `crawler` | collection | builtin | asset, host | endpoint, parameter, javascript, api, technology, evidence | endpoint.discovered, api.discovered, technology.detected, discovery.completed |
| `crlf` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `csp` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `dashboard` | platform | builtin | asset | observation | — |
| `disclosure` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `discovery` | collection | builtin | asset | asset | asset.discovered, discovery.completed |
| `dns` | collection | builtin | asset | dns_record, host, certificate | host.discovered, certificate.discovered, discovery.completed |
| `dns-deep` | security | builtin | asset | dns_record, finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `dns-email` | security | builtin | asset | dns_record, email, auth_flow, finding, evidence, observation | auth_flow.discovered, finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `email` | collection | builtin | asset | email, dns_record, host | host.discovered, discovery.completed |
| `evidence` | platform | builtin | asset | evidence | — |
| `findings` | platform | builtin | asset | finding, vulnerability | — |
| `graphql` | analysis | builtin | asset | api, endpoint, hypothesis | api.discovered, endpoint.discovered, hypothesis.generated, analysis.required |
| `graphql-depth` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `headers` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `historical` | analysis | builtin | asset | hypothesis | hypothesis.generated, analysis.required |
| `hostheader` | security | builtin | asset | host, finding, evidence, observation | host.discovered, finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `idor-scale` | security | builtin | asset | auth_flow, finding, evidence, observation | auth_flow.discovered, finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `integrations` | platform | builtin | asset | observation | — |
| `javascript` | analysis | builtin | asset | javascript, hypothesis | hypothesis.generated, analysis.required |
| `jwt-attacks` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `library-cve` | security | builtin | asset | javascript, vulnerability, finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `misconfig` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `network` | collection | builtin | asset, host, configuration | host, service, technology, certificate, observation, evidence, relationship | host.discovered, service.identified, technology.detected, certificate.discovered, discovery.completed |
| `openapi-ingest` | security | builtin | asset | api, parameter, finding, evidence, observation | api.discovered, finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `parameters` | analysis | builtin | asset | parameter, hypothesis | hypothesis.generated, analysis.required |
| `pii-sweep` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `pipeline` | workflow | builtin | asset | asset, endpoint, relationship, finding, report | asset.discovered, endpoint.discovered, task.completed, validation.requested |
| `race` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `recon` | collection | builtin | asset, configuration | asset, host, dns_record, service, technology, certificate | asset.discovered, host.discovered, service.identified, technology.detected, certificate.discovered, discovery.completed |
| `reports` | reporting | builtin | asset | service, report | service.identified |
| `security` | security | builtin | asset, endpoint, technology, service, configuration | finding, vulnerability, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `settings` | platform | builtin | asset | observation | — |
| `smuggling` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `ssrf-depth` | security | builtin | asset | cloud_asset, finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `storage` | collection | builtin | asset | asset | asset.discovered, discovery.completed |
| `storage-probe` | security | builtin | asset | cloud_asset, finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `takeover` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `takeover-enrich` | security | builtin | asset | dns_record, certificate, finding, evidence, observation | certificate.discovered, finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `takeover-verify` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `target` | platform | builtin | asset | observation | — |
| `tasks` | platform | builtin | asset | observation | — |
| `technologies` | collection | builtin | asset, host, endpoint | technology, relationship | technology.detected, discovery.completed |
| `timeline` | platform | builtin | asset | asset | asset.discovered |
| `tls` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `upload-xss` | security | builtin | asset | endpoint, finding, evidence, observation | endpoint.discovered, finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `websocket` | security | builtin | asset | finding, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `workers` | platform | builtin | asset | observation | — |
| `workflow:access_map` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:active_confirm` | assessment | builtin | finding, evidence | finding, evidence | — |
| `workflow:adaptive_reasoning` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:api_discover` | collection | builtin | asset, endpoint | api, endpoint | api.discovered, endpoint.discovered, discovery.completed |
| `workflow:api_drift` | collection | builtin | asset, endpoint | api, endpoint | api.discovered, endpoint.discovered, discovery.completed |
| `workflow:archival` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:auth_analyze` | workflow | builtin | asset | auth_flow | auth_flow.discovered, task.completed, validation.requested |
| `workflow:browser_crawl` | collection | builtin | asset, host | endpoint, parameter, javascript, api, technology, evidence | endpoint.discovered, api.discovered, technology.detected, discovery.completed |
| `workflow:cloud_storage` | collection | builtin | asset, host | cloud_asset, host, relationship | host.discovered, discovery.completed |
| `workflow:contract_plan` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:crawl` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:diff_report` | workflow | builtin | asset | service, report | service.identified, task.completed, validation.requested |
| `workflow:distributed` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:email` | collection | builtin | asset | email, dns_record, host | host.discovered, discovery.completed |
| `workflow:http_analyze` | collection | builtin | asset, host, endpoint | technology, relationship | technology.detected, discovery.completed |
| `workflow:intelligence` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:js_analyze` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:monitoring` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:network` | collection | builtin | asset, host, configuration | host, service, technology, certificate, observation, evidence, relationship | host.discovered, service.identified, technology.detected, certificate.discovered, discovery.completed |
| `workflow:parameters` | workflow | builtin | asset | parameter | task.completed, validation.requested |
| `workflow:passive` | collection | builtin | asset, configuration | asset, host, dns_record, service, technology, certificate | asset.discovered, host.discovered, service.identified, technology.detected, certificate.discovered, discovery.completed |
| `workflow:planner_execute` | workflow | builtin | asset | asset, endpoint, relationship, finding, report | asset.discovered, endpoint.discovered, task.completed, validation.requested |
| `workflow:recon` | collection | builtin | asset, configuration | asset, host, dns_record, service, technology, certificate | asset.discovered, host.discovered, service.identified, technology.detected, certificate.discovered, discovery.completed |
| `workflow:reporting` | reporting | builtin | asset, finding, evidence, technology, service | report | — |
| `workflow:research` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:revalidate` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:role_matrix` | workflow | builtin | asset | role | task.completed, validation.requested |
| `workflow:security` | security | builtin | asset, endpoint, technology, service, configuration | finding, vulnerability, evidence, observation | finding.observation_recorded, finding.candidate_created, evidence.collected, suspicious_behavior.detected |
| `workflow:security_legacy` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:sla` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:takeover` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflow:validate` | assessment | builtin | vulnerability, evidence, endpoint | finding, evidence | — |
| `workflow:web` | workflow | builtin | asset | observation | task.completed, validation.requested |
| `workflows` | workflow | builtin | asset | observation | task.completed, validation.requested |

## Notes / limitations

- Planner edges use *required* input kinds only; mutual producers (e.g. recon↔pipeline on `asset`) collapse into one SCC block.
- Health merges `enqueue_job` rows and `list_security_runs` (`security:<check>`); status is `ok` / `degraded` / `available`, with `executions`, `error_rate`, and `last_duration_seconds` derived from the same rows.
- The platform bus is in-process; cross-process consumers poll `recent()` or the knowledge store.
- Plugin modules register via `ModuleRegistry.register(ModuleContract(...))`; duplicate names raise unless `replace=True`. Directory plugins are loaded with `contracts plugins <dir>` or `load_plugins(registry, dir)`; a broken plugin is reported in the load report instead of aborting startup.
- Intelligence correlation runs on the bus (GUI lifespan attaches it) and in bulk (`correlate_snapshot`, used by the workflow `intelligence` stage and the reasoning assessor).
- Reasoning assessments are persisted as reasoning decisions (`kind=assessment`) so cycles can be compared over time.
