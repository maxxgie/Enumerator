# Phase 1 Specification — What Was Built

**Status:** Complete and verified (all tests pass, CLI runs).
**Scope:** The money-making core engine. A working CLI that discovers subdomains, resolves CNAMEs, matches fingerprints, verifies takeovers, and produces submission-ready reports — with scope enforcement and an audit trail.

---

## Files Created

```
Enumerator/
├── requirements.txt          # Python dependencies
├── spec.md                   # Master full-project spec
├── phase1-spec.md            # This file
├── scanner/
│   ├── __init__.py           # Package marker + version
│   ├── config.yaml           # Fingerprint DB (20 services) + settings + scope
│   ├── scope.py              # In-scope enforcement (hard-fail)
│   ├── audit.py              # JSONL timestamped audit log
│   ├── discovery.py          # crt.sh passive + active brute-force + permutations
│   ├── resolver.py           # DNS resolution, wildcard detection, CNAME chain
│   ├── fingerprints.py       # YAML load + multi-signal matching + classification
│   ├── verifier.py           # Async HTTP verification + confidence routing
│   ├── report.py             # JSON / CSV / Markdown export
│   └── main.py               # CLI entrypoint (click + rich)
└── tests/
    ├── mock_server.py        # Local mock of unclaimed service responses
    └── test_phase1.py        # Unit tests (scope, fingerprints, report)
```

---

## Module Responsibilities

| Module | Responsibility |
|--------|----------------|
| `scope.py` | `Scope` allow/exclude lists; `enforce()` raises `ScopeError` (hard-fail) before any request leaves the tool. Empty allow-list blocks all active scanning. |
| `audit.py` | Thread-safe JSONL append of every event with UTC timestamp — good-faith compliance evidence. |
| `discovery.py` | Passive via crt.sh JSON; active async DNS brute-force over a configurable wordlist (19 built-in prefixes + file override); permutation generation (`dev-`, `-staging`, etc.); merge/dedupe. |
| `resolver.py` | `detect_wildcard()` random-probe pre-check; `cname_chain()` follows multi-hop CNAMEs; retry with exponential backoff; concurrency-limited. |
| `fingerprints.py` | Loads YAML DB; `match_cname()` with wildcard-pattern support; `verify_signature()` multi-signal (body + status); `classify()` routes high→vulnerable, medium/low→needs_manual_verification. |
| `verifier.py` | Async HTTP(S) fetch with semaphore concurrency cap, per-request delay, 429/503 backoff honoring `Retry-After`, retries; classifies each candidate. |
| `report.py` | Saves timestamped JSON (full raw), CSV (flat triage), Markdown (jinja2, program-ready, grouped findings + evidence). |
| `main.py` | CLI: `python -m scanner.main <target>`; flags `--config`, `--passive`, `--output`; per-root scope enforcement; rich console progress; summary. |

---

## Fingerprint Database (20 starter services)

GitHub Pages, AWS S3, Heroku, Shopify, Zendesk, Fastly, Ghost, Tumblr, WordPress, Bitbucket, Surge.sh, Netlify, Readthedocs, Intercom, Webflow, Kinsta, Pantheon, Cargo, Uptimerobot (+ config structure to add more). Each entry: `service`, `cname_pattern`, `fingerprint`, `http_status`, `confidence`.

---

## Key Behaviors (Phase 1 guarantees)

- **Scope hard-fail:** out-of-scope root → `ScopeError`, logged, scan skipped. Never warn-and-continue.
- **Wildcard detection:** random subdomain probed first; if it resolves, a warning is emitted (brute-force results flagged noisy).
- **Confidence routing:** high-confidence signature match → `vulnerable`; medium/low → `needs_manual_verification` (never auto-confirmed).
- **Audit trail:** every passive query, brute-force batch, verification, and scope error written to `reports/audit.jsonl`.
- **Resumability of output:** each run writes new timestamped report files (no overwrite).

---

## Verification Performed

- `python -m pip install -r requirements.txt` — dependencies installed (Python 3.13).
- `python tests/test_phase1.py` — **all tests passed** (scope in/out, CNAME matching, classification, report generation).
- `python -m scanner.main --help` — CLI renders correctly.

---

## Usage

```bash
# Passive-only recon (public logs, no target infra touched)
python -m scanner.main example.com --passive

# Full scan (ensure example.com is in scope.allow in config.yaml first)
python -m scanner.main example.com

# Multiple roots from a file
python -m scanner.main targets.txt --config scanner/config.yaml
```

Before scanning a real Bugcrowd target, edit `scope.allow` in `scanner/config.yaml` to list the program's in-scope domains.

---

## Not Included in Phase 1 (deferred per master spec)

Rate-limit backoff is in; **not yet built:** resumable checkpointing, pydantic config validation, SARIF, Prometheus metrics, plugin entrypoints, passive-only extra OSINT sources (Anubis/RapidDNS/etc.), screenshots (Playwright), web dashboard, scheduler, Slack/Discord webhooks, Docker/packaging, fingerprint staleness CI. These are Phase 2–4 in `spec.md`.

## Catalog Coverage (see spec.md Section 14)

Phase 1 delivers the money-making core subset of the full professional catalog:
- **14.1** async engine + rate limiting (partial).
- **14.2** crt.sh passive + active brute-force + permutation (partial).
- **14.3** wildcard + CNAME (partial).
- **14.4** CNAME chain resolution (partial).
- **14.5** 20 starter fingerprints (partial).
- **14.6** basic HTTP status/body analysis (partial).
- **14.8** automated verification + evidence + confidence (partial).
- **14.9** wildcard + multi-signal FP reduction (partial).
- **14.13** JSON/CSV/Markdown reports (partial).
- **14.15** core CLI (partial).
- **14.20** fingerprint DB (partial).

All remaining catalog items are scheduled in Phase 2 (robustness/accuracy), Phase 3 (pro engine/assets/monitor), and Phase 4 (platform/enterprise/AI) per `spec.md` Section 11.