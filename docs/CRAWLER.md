# Web Crawler / Web Intelligence

## Overview

The crawler is integrated into the existing platform. It does not replace the
Spec 04 `scanner/platform/crawl/` engine; `scanner/platform/crawler/` is the
public facade and adds parsing, JavaScript analysis, technology detection,
scheduling, storage, and resume helpers around that durable engine.

## Package layout

- `scanner/platform/crawler/engine.py` — `CrawlerEngine`, resume support.
- `scanner/platform/crawler/spider.py` — scope/robots-aware URL spider.
- `scanner/platform/crawler/scheduler.py` — priority queue and rate limiter.
- `scanner/platform/crawler/parser.py` — HTML links, scripts, forms, params.
- `scanner/platform/crawler/extractor.py` — query/JS/inline parameter extraction.
- `scanner/platform/crawler/js_analyzer.py` — endpoints, secrets, libraries.
- `scanner/platform/crawler/technology.py` — header/body technology signatures.
- `scanner/platform/crawler/parameters.py` — query/body parameter parsing.
- `scanner/platform/crawler/storage.py` — database repository facade.
- `scanner/platform/crawler/models.py` — entity aliases and dataclasses.
- `scanner/platform/crawler/config.py` — crawler configuration.
- `scanner/platform/crawler/robots.py` — robots rules re-export.
- `scanner/platform/crawler/sitemap.py` — sitemap XML parsing.

## Entities

Schema version is now **18**. Real `Endpoint` and `Parameter` tables were added;
existing `WebUrl`, `JsFile`, and `TechHit` tables are reused.

| Name | Entity / table |
|------|----------------|
| `WebURL` | `WebUrl` (`web_urls`) |
| `Endpoint` | `Endpoint` (`endpoints`) |
| `JavaScriptFile` | `JsFile` (`js_files`) |
| `Parameter` | `Parameter` (`parameters`) |
| `TechnologyHit` | `TechHit` (`tech_hits`) |

Durable crawl state remains `CrawlJob`, `CrawlUrl`, `CrawlParam`, `CrawlForm`,
and `CrawlSession`. New tables are created by `Base.metadata.create_all` on
startup; no destructive data migration is performed.

## Configuration

Existing `scanner/config.yaml` keys are reused:

```yaml
crawl_enabled: true
crawl_max_pages: 100
crawl_max_depth: 3
crawl_max_hosts: 10
crawl_concurrency: 10
crawl_timeout: 15.0
crawl_respect_robots: true
crawl_render_js: false
```

`CrawlerConfig.from_mapping()` accepts the short keys (`max_pages`, etc.) and
`to_engine_cfg()` emits the existing `crawl_*` keys.

## CLI

```powershell
python -m scanner.main crawl run --program 1 --seed https://example.com/
python -m scanner.main crawl enqueue --program 1 --seed https://example.com/
python -m scanner.main crawl worker --name crawler-1 --queue crawler
python -m scanner.main crawl resume --program 1 --job 1
python -m scanner.main crawl jobs --program 1
python -m scanner.main crawl urls --program 1 --job 1
python -m scanner.main crawl params --program 1 --job 1
python -m scanner.main crawl forms --program 1 --job 1
python -m scanner.main crawl endpoints --program 1
python -m scanner.main crawl js --program 1
python -m scanner.main crawl tech --program 1
python -m scanner.main crawl stats --program 1
python -m scanner.main crawl import sitemap --program 1 --path sitemap.xml
```

The interactive console exposes the same actions under **Web Intelligence**:
crawl, resume, endpoints, JavaScript, technologies, and stats.

## Distributed queue

`crawl enqueue` creates a durable `CrawlJob` and a `Task` on the configured
queue (`crawl_queue`, default `crawler`). `crawl worker` runs
`CrawlerTaskWorker`, which claims tasks and executes the same `CrawlerEngine`.
Resume tasks re-enqueue pending URLs for the existing job. Multiple workers can
share the database and queue.

## API

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/crawler/jobs` | List durable crawl jobs |
| GET | `/api/crawler/urls` | List crawled URLs |
| GET | `/api/crawler/params` | List extracted parameters |
| GET | `/api/crawler/endpoints` | List API endpoints |
| GET | `/api/crawler/js` | List JavaScript facts |
| GET | `/api/crawler/technologies` | List observed technologies |
| GET | `/api/crawler/stats` | Crawler counters |
| POST | `/api/crawler/run` | Start a crawl |
| POST | `/api/crawler/resume` | Resume a job from pending URLs |

The existing `/api/crawl/*` routes remain unchanged.

## Reporting

The HTML dashboard Crawl section now includes a Crawler Intelligence summary
with API endpoint, JavaScript file, and technology counts. Existing API,
JavaScript, and technology sections remain available.

## Verification

- `python -m compileall -q scanner tests`
- `python -m pytest -q` → `199 passed`
- `python -m scanner.main crawl --help` lists all crawler commands.

## Changed files

- `scanner/platform/crawler/` — integrated crawler facade package and queue.
- `scanner/platform/crawl/engine.py` — optional `extra_seeds`; endpoint/parameter persistence.
- `scanner/core/db.py` — schema v18, `Endpoint`/`Parameter`, stats, retention.
- `scanner/core/config.py`, `scanner/config.yaml` — crawler queue/retention/backpressure.
- `scanner/platform/api.py` — crawler REST routes.
- `scanner/main.py` — crawler enqueue/worker/stats commands and retention.
- `scanner/cli/workflow.py`, `scanner/cli/menu.py` — crawler-backed actions.
- `scanner/reporting/web.py` — crawler intelligence summary.
- `tests/test_crawler_package.py`, `tests/test_crawler_hardening.py` — offline tests.