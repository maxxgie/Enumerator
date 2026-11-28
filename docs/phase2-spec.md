# Phase 2 Specification — What Will Be Built

**Status:** Planned (not yet implemented).
**Depends on:** Phase 1 (complete).
**Theme:** Robustness + accuracy. Turn the working core into a tool that survives real-world targets at scale and produces trustworthy, pipeline-integrable output.

---

## 1. Goals

- Make scans **resumable** so an interrupted run continues instead of restarting.
- Make the async DNS/HTTP layer **reliable at scale** (50k+ subdomains) without memory spikes or self-inflicted DoS.
- **Reduce false positives** via deeper multi-signal scoring and wildcard-aware verification.
- Make output **pipeline-friendly** (SARIF) and **observable** (Prometheus metrics).
- **Validate config at startup** so a malformed `config.yaml` fails before scanning, not mid-run.
- Add **captured-fixture tests** to lock fingerprint accuracy against regressions.

## 2. Non-Goals (Phase 2)

- No web dashboard, scheduler, or SaaS (Phase 4).
- No plugin entrypoints or Docker/packaging (Phase 3).
- No screenshots (deferred; Playwright is heavy).

---

## 3. Feature Set

### 3.1 Resumable scans (`scanner/state.py` — new)
- Persist a checkpoint file (JSON) per root: discovered hosts, resolved records, verification results keyed by host.
- On start, load checkpoint if present and `--resume` (default on); skip already-completed hosts.
- Atomic writes (write temp + rename) so a crash mid-write never corrupts state.
- Checkpoint flushed every N completions (configurable `checkpoint_every`).
- Final report merges checkpoint results + newly completed.

### 3.2 Reliability hardening (`resolver.py`, `verifier.py`)
- **Connection pooling:** single shared `httpx.AsyncClient` with explicit `Limits(max_connections, max_keepalive)` instead of per-call clients.
- **Backpressure:** bounded queue feeding workers so memory stays flat regardless of host count.
- **DNS caching:** in-run LRU cache of host→records to avoid duplicate lookups across permutations.
- **Retry budget:** cap total retries per host; record hosts that exhaust retries as `resolve_failed` rather than silently dropping.
- **Graceful degradation:** if crt.sh is down, continue with active-only and flag reduced coverage in the summary.

### 3.3 Accuracy: multi-signal scoring (`fingerprints.py`)
- Extend fingerprint entries with optional `body_hash`, `header_contains`, `redirect_chain`.
- `verify_signature()` scores across all present signals; require the configured confidence threshold.
- **Wildcard-aware verification:** if `resolver.detect_wildcard` flagged the root, downgrade ambiguous matches to `needs_manual_verification` and annotate the finding.
- **Chain-aware matching:** match fingerprint against any hop in the CNAME chain, not only the final target.

### 3.4 Config validation (`scanner/config.py` — new)
- Pydantic models for `Settings`, `ScopeConfig`, `Fingerprint`.
- `load_config()` validates and raises a clear, aggregated error listing every invalid field before any network activity.
- Reject unknown confidence values; require `service`/`cname_pattern`/`fingerprint`.

### 3.5 SARIF output (`report.py`)
- Emit SARIF 2.1.0 JSON mapping each `vulnerable`/`needs_manual_verification` finding to a result with rule id = service, level by confidence, and evidence snippet.
- Integrates with GitHub code scanning / CI.

### 3.6 Metrics (`scanner/metrics.py` — new)
- Prometheus text-format counters/gauges: `subdomains_discovered`, `candidates_checked`, `confirmed_total`, `manual_review_total`, `resolve_failures`, `http_429_total`, `scan_duration_seconds`.
- Written to `reports/metrics.prom` at end of run; optional `--metrics-port` to expose during long scans (Phase 2 optional).

### 3.7 Fixture tests (`tests/fixtures/` + `tests/test_phase2.py`)
- Captured real unclaimed responses per service (GitHub, S3, Heroku, Shopify, …) stored as files.
- Tests assert `match_cname` + `classify` produce expected status for each fixture.
- **Resume test:** run, interrupt, resume → no duplicate work, identical final report.
- **Wildcard test:** wildcard root downgrades ambiguous match.
- **Config-validation test:** malformed config raises with field names.

### 3.8 Scan control & speed (`scanner/queue.py` — new, `main.py`)
- **Scan queue management:** central queue of hosts feeding bounded workers.
- **Pause / resume / cancel:** control flags checked by workers; pause drains in-flight then holds; cancel aborts and checkpoints.
- **Retry failed scans:** hosts marked `resolve_failed`/`error` re-queued in a retry pass with its own budget.
- **Scan speed modes:** `fast` (high concurrency, no delay), `normal` (default), `deep` (low concurrency, delays, full DNS suite hooks) — presets over `concurrency`/`per_request_delay`.
- **Proxy support:** `settings.proxy` applied to the shared httpx client.
- **IPv6 support:** resolver AAAA queries + `family` toggle; hosts with only AAAA handled.
- **Timeout management:** per-stage timeouts surfaced in summary; exhausted hosts flagged, not dropped.

## Catalog Coverage (see spec.md Section 14)

Phase 2 completes the robustness/accuracy layer:
- **14.1** queue, pause/resume/cancel, retry-failed, speed modes, proxy, IPv6, timeout mgmt (multi-threaded + distributed deferred to Phase 4).
- **14.2** reliability of discovery (caching, degradation) — new OSINT sources Phase 3.
- **14.3/14.4** reliability + chain-aware matching — full DNS suite Phase 3.
- **14.6** shared client + backpressure — full HTTP/TLS Phase 3.
- **14.9** wildcard + multi-signal FP reduction (CDN/parking Phase 3).
- **14.13** SARIF added.
- **14.15** CLI options (thread/timeout/wordlist/output/depth).
- **14.25** config files, debug mode, logging, unit testing framework.
- **14.26** metrics collection.

Remaining catalog items → Phase 3 (pro engine/assets/monitor) and Phase 4 (platform/enterprise/AI).

---

## 4. New / Changed Files

```
scanner/
├── config.py          # NEW — pydantic validation
├── state.py           # NEW — resumable checkpoints
├── metrics.py         # NEW — Prometheus metrics
├── resolver.py        # EDIT — pooling, DNS cache, retry budget
├── verifier.py        # EDIT — shared client, backpressure, wildcard-aware
├── fingerprints.py    # EDIT — multi-signal, chain-aware
├── report.py          # EDIT — SARIF export
├── discovery.py       # EDIT — graceful degradation flag
└── main.py            # EDIT — --resume, --metrics-port, checkpoint wiring
tests/
├── fixtures/          # NEW — captured responses per service
└── test_phase2.py     # NEW — resume, wildcard, config, fixture tests
```

---

## 5. Acceptance Criteria

- Killing a scan at 50% and re-running completes it with no duplicate DNS/HTTP for finished hosts; final report identical to an uninterrupted run.
- A malformed `config.yaml` (bad confidence, missing field) fails at startup with every offending field named, before any request.
- Fixture suite passes for all 20 services; a deliberately broken fingerprint edit fails at least one fixture test.
- Wildcard root causes ambiguous matches to route to `needs_manual_verification`, never `vulnerable`.
- 50k-host synthetic run completes with flat memory (bounded queue) and emits `metrics.prom` + SARIF alongside JSON/CSV/MD.
- All Phase 1 tests still pass.

---

## 6. Build Order

1. `config.py` validation (unblocks safe config edits).
2. `state.py` + `main.py` resume wiring.
3. `resolver.py`/`verifier.py` reliability (pooling, cache, backpressure).
4. `fingerprints.py` multi-signal + chain-aware + wildcard downgrade.
5. `report.py` SARIF + `metrics.py`.
6. `tests/fixtures/` + `test_phase2.py`.

---

## 7. Risks & Mitigations

| Risk | Mitigation |
|------|-----------|
| Checkpoint corruption on crash | Atomic temp+rename writes. |
| Shared client lifecycle bugs | Single client owned by orchestrator, closed in `finally`. |
| Fixture drift from real services | Phase 3 staleness CI job (scheduled) re-captures. |
| SARIF schema errors | Validate against a known SARIF 2.1.0 fixture in tests. |