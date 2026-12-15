# Source-Code-Assisted Assessment

Static analysis of a local source tree whose sink leads are correlated
with observed endpoints and fed into the existing hypothesis planner
and executor engines. Implementation:
`scanner/platform/source_assessment/` (`rules.py`, `analyzers.py`,
`engine.py`), persisted through the existing hypothesis and
reasoning-decision tables — no schema change, no new findings store.

## Principle

Black-box testing observes behaviour; source review explains *why* an
endpoint is dangerous before a single probe is sent. Every
user-controllable value in code is treated as untrusted until the code
shows conversion or sanitisation, and every dangerous operation the
value can reach (SQL, OS command, filesystem path, redirect target,
HTML output, outbound URL, deserialisation) is a candidate sink.
Source findings are **leads, not confirmed vulnerabilities**: they are
recorded as hypotheses and only become findings through the existing
authorized validation engines behind their gates.

## Analysis pipeline

1. **Ingestion** — deterministic walk of the supplied tree. Skips VCS
   and build directories (`.git`, `node_modules`, `venv`, `dist`,
   `target`, ...), hidden directories, symlinked files, files over
   the size cap (default 1 MB), and binary files. Caps total files
   (default 5000, reported as truncated). Recognised languages:
   Python, JavaScript/TypeScript, Java, PHP, Go, Ruby, C#.
2. **Python taint tracking (AST)** — intra-procedural flow over the
   `ast` tree: assignments, augmented assignments, loop/`with`
   bindings propagate taint; sanitizer calls (`int()`, `float()`,
   `escape()`, `quote()`, ...) clear it; parameterised SQL
   (`%s`/`?` placeholders with bound arguments) is not tainted.
   Route-decorated handler parameters (Flask/FastAPI style) are
   sources. Unparseable files fall back to the line analyser.
3. **Generic line analysis** — for other languages: simple assignment
   and destructuring taint tracking plus per-language source/sink
   pattern tables. Lower confidence than the AST pass; multi-line
   calls and inter-file flows are out of scope and still reported as
   untainted sink leads.
4. **Semgrep (optional)** — when the `semgrep` binary is on PATH and a
   config is supplied (`--semgrep-config`) or a `.semgrep.yml` /
   `.semgrep.yaml` / `.semgrep-rule.yaml` exists in the source root,
   results are normalised into the same sink model. Without a config
   nothing is fetched from the network; the built-in analysers run
   alone and the status says so.
5. **Route extraction & correlation** — routes are harvested from
   decorators/annotations/registrations (Flask/FastAPI, Express,
   Spring `@GetMapping`, Go `HandleFunc`, ...), normalised
   (`{id}`, `:id`, `<id>`, numeric and UUID segments all become
   `{}`), and matched against stored endpoint profiles, preferring a
   method match. A sink's route is its enclosing handler (Python) or
   the nearest route declaration in the file (other languages).
6. **Persistence** — correlated sinks are grouped by
   (profile, category) into one planner hypothesis each, carrying the
   sink list as signals; every sink also gets a `source_analysis`
   reasoning decision (deduplicated on rerun). Uncorrelated sinks
   record decisions only — there is no observed endpoint to test yet.

## Sink → hypothesis mapping

| Sink kind | Hypothesis category | Executor step |
|---|---|---|
| SQL execution, OS command, dynamic code, unsafe deserialisation | `injection_surface` | `vuln_research/audit_discovered` |
| Reflected HTML output | `reflected_xss_surface` | `security_module/reflected-xss` |
| Persisted HTML output | `stored_xss_surface` | `security_module/stored-xss` (authorized) |
| Filesystem path use | `path_traversal` | `vuln_research/audit_discovered` |
| Redirect target | `open_redirect` | `vuln_research/audit_discovered` |
| Outbound request URL | `ssrf_surface` | `vuln_research/audit_discovered` |
| Hard-coded credential | `information_disclosure` | `manual/response_review` |

Priority and confidence scale with proven taint flow: AST-proven
taint (80) > generic taint (65) > Semgrep (62) > sink-only leads
(40–55). Placeholder secrets (`example`, `changeme`, ...) are ignored.

## Usage

```powershell
# Dry run (prints sinks, persists nothing)
python -m scanner.main research source-assessment --program 1 --path C:\src\app

# Record correlated hypotheses + decisions for the planner
python -m scanner.main research source-assessment --program 1 --path C:\src\app --record

# With an explicit Semgrep ruleset
python -m scanner.main research source-assessment --program 1 --path C:\src\app --record --semgrep-config C:\rules\.semgrep.yml
```

- Workflow module `source_assessment` (in the `full` preset after
  `deep_assessment`): requires `source_path` in the run config;
  skipped gracefully when unset. Config keys: `source_path`,
  `source_max_files`, `source_max_file_bytes`, `semgrep_config`,
  `semgrep` (default true).
- API: `GET|POST /api/intelligence/source-assessment` (manual API)
  and `GET|POST /intelligence/source-assessment` (FastAPI). `POST`
  requires `scan:run` and records; `GET` with `path=` analyses
  read-only, without `path` returns stored sinks. `path` is a
  server-local filesystem path — only expose this API to trusted
  operators.
- Assessment reasoner: `AssessmentReasoner.assess(pid, source_path=...)`
  surfaces a `source_assessment` summary (stored counts when no path
  is given).
- Dashboard page `source_assessment` and overview stats
  `source_sinks` / `source_sinks_tainted`; storage read via
  `Database.list_source_sinks(program_id, category=None, limit=500)`.
- GUI: Intelligence → **Source Assessment** tab (server-local path
  input + Run, stored sinks listed) and the PyQt **Source Assessment**
  module.

## Limitations

- Intra-procedural, intra-file only: no cross-function or
  cross-service taint, no framework-specific ORM query-builder
  modelling beyond the listed sink calls.
- Generic line analysis misses multi-line calls; those sinks appear
  as untainted leads for manual review.
- Route correlation is exact after normalisation; prefix-mounted
  routers and rewritten URLs can miss correlation (the sink is still
  recorded as a decision).
- Nothing is executed: target code never runs, and no request is
  sent by this subsystem.
