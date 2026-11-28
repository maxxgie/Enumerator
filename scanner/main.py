"""CLI entrypoint for the Subdomain Takeover Scanner (Phase 3)."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from pathlib import Path

import click
from rich.console import Console

from . import risk as risk_mod
from .assets import AssetInventory
from .audit import AuditLog
from .config import load_config
from .db import Database
from .discovery import discover
from .fingerprints import FingerprintDB
from .metrics import Metrics
from .monitor import Monitor
from .notify import Notifier
from .plugins import load_custom_fingerprints, load_fingerprint_plugins, merge
from .queue import ScanQueue, apply_speed
from .report import Report
from .resolver import Resolver
from .scope import Scope, ScopeError
from .state import ScanState
from .verifier import Verifier

console = Console()


def read_targets(target: str) -> list[str]:
    p = Path(target)
    if p.is_file():
        return [line.strip() for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [target.strip()]


async def scan_root(root: str, cfg_dict: dict, scope: Scope, fpdb: FingerprintDB,
                    audit: AuditLog, report: Report, metrics: Metrics, resume: bool,
                    notifier: Notifier | None) -> list[dict]:
    scope.enforce(root)
    console.print(f"[bold cyan]Scanning {root}[/bold cyan]")
    settings = cfg_dict["settings"]
    resolver = Resolver(cfg_dict)
    wildcard = await resolver.detect_wildcard(root)
    if wildcard:
        console.print(f"[yellow]Wildcard DNS detected on {root} — ambiguous matches routed to manual review.[/yellow]")

    state = ScanState(root, settings["report_dir"])
    loaded = resume and state.load()
    if loaded:
        console.print(f"[dim]Resuming: {len(state.data['completed'])} hosts already done.[/dim]")

    hosts = await discover(root, cfg_dict, resolver, audit)
    metrics.inc("subdomains_discovered", len(hosts))
    console.print(f"Discovered [green]{len(hosts)}[/green] subdomains.")

    pending = [h for h in hosts if not (resume and state.is_done(h))]
    queue = ScanQueue(hosts=pending)

    def _progress(stats) -> None:
        console.print(f"[dim]Progress: {stats.processed}/{stats.total} "
                      f"({stats.progress_pct}%) failed={stats.failed}[/dim]")

    queue.on_progress = _progress
    sem = asyncio.Semaphore(resolver.concurrency)

    async def worker(host: str) -> dict:
        async with sem:
            rec = await resolver.resolve_record(host)
            state.record(host, rec)
            return rec

    records = await queue.run(worker, resolver.concurrency)
    retry = queue.retry_failed()
    if retry:
        console.print(f"[yellow]Retrying {len(retry)} failed hosts...[/yellow]")
        metrics.inc("resolve_failures", len(retry))
        records.extend(await queue.run(worker, resolver.concurrency))

    verifier = Verifier(cfg_dict, fpdb, audit, metrics)
    results = await verifier.run(records)

    if settings.get("enable_risk", True):
        risk_mod.enrich(results)

    for r in results:
        state.mark_done(r["subdomain"], r)
    state.checkpoint()

    if settings.get("enable_assets", True):
        AssetInventory(settings["report_dir"]).record(root, results)

    if settings.get("enable_monitor", False):
        event = Monitor(settings["report_dir"]).diff(root, results)
        if event["new_takeover_risk"]:
            console.print(f"[red]New takeover risk: {event['new_takeover_risk']}[/red]")

    if notifier:
        for r in results:
            if r["status"] == "vulnerable":
                notifier.notify(r)

    confirmed = sum(1 for r in results if r["status"] == "vulnerable")
    console.print(f"[bold]Confirmed:[/bold] [green]{confirmed}[/green] vulnerable.")
    return results


@click.command()
@click.argument("target")
@click.option("--config", default="scanner/config.yaml", help="Path to config.yaml")
@click.option("--passive", is_flag=True, help="Passive discovery only (public logs).")
@click.option("--output", default=None, help="Report output directory.")
@click.option("--speed", type=click.Choice(["fast", "normal", "deep"]), default=None)
@click.option("--proxy", default=None, help="HTTP proxy URL.")
@click.option("--no-resume", is_flag=True, help="Ignore checkpoint and start fresh.")
@click.option("--metrics-port", type=int, default=None, help="Expose live Prometheus metrics on this port at /metrics.")
@click.option("--monitor", is_flag=True, help="Enable continuous-monitoring diff.")
@click.option("--notify", is_flag=True, help="Enable notifications on confirmed vulns.")
@click.option("--custom-fingerprints", default=None, help="Extra fingerprints YAML.")
@click.option("--db", default="scanner.db", help="Database path (platform persistence).")
@click.option("--dashboard", default=None, help="Write HTML dashboard to this path.")
@click.option("--serve", type=int, default=None, help="Serve REST API on this port.")
def main(target: str, config: str, passive: bool, output: str | None, speed: str | None,
         proxy: str | None, no_resume: bool, metrics_port: int | None, monitor: bool,
         notify: bool, custom_fingerprints: str | None, db: str, dashboard: str | None,
         serve: int | None) -> None:
    try:
        cfg = load_config(config)
    except ValueError as exc:
        console.print(f"[bold red]CONFIG ERROR:[/bold red]\n{exc}")
        raise SystemExit(1)

    settings = cfg.settings
    if passive:
        settings.passive_only = True
    if output:
        settings.report_dir = output
    if speed:
        settings.speed = speed
    if proxy:
        settings.proxy = proxy
    if monitor:
        settings.enable_monitor = True
    if notify:
        settings.enable_notify = True
    resume = settings.resume and not no_resume

    cfg_dict = cfg.model_dump()
    cfg_dict["settings"] = apply_speed(cfg_dict["settings"], settings.speed)

    audit = AuditLog(settings.audit_log)
    report = Report(settings.report_dir)
    scope = Scope.from_config(cfg_dict)
    fpdb = FingerprintDB.from_config(cfg_dict)

    extra = load_fingerprint_plugins()
    if custom_fingerprints:
        extra += load_custom_fingerprints(custom_fingerprints)
    if extra:
        fpdb = merge(fpdb, extra)

    metrics = Metrics()
    metrics_server = None
    if metrics_port:
        from .metrics import serve_metrics
        metrics_server = serve_metrics(metrics, metrics_port)
        console.print(f"[green]Metrics on http://127.0.0.1:{metrics_port}/metrics[/green]")
    notifier = Notifier(cfg_dict, audit) if settings.enable_notify else None

    targets = read_targets(target)
    start = time.perf_counter()

    async def run() -> list[dict]:
        all_results = []
        for root in targets:
            try:
                all_results.extend(
                    await scan_root(root, cfg_dict, scope, fpdb, audit, report,
                                    metrics, resume, notifier))
            except ScopeError as exc:
                console.print(f"[bold red]SCOPE ERROR:[/bold red] {exc}")
                audit.write("scope_error", root=root, error=str(exc))
        return all_results

    results = asyncio.run(run())
    elapsed = time.perf_counter() - start
    metrics.set_gauge("scan_duration_seconds", round(elapsed, 2))
    metrics.save(Path(settings.report_dir) / "metrics.prom")
    if metrics_server is not None:
        metrics_server.shutdown()
        metrics_server.server_close()

    saved = report.save(targets, results, elapsed)
    console.print(f"[bold]Reports:[/bold] " + ", ".join(
        saved[k] for k in ("json", "csv", "markdown", "html", "xml", "sarif") if k in saved))

    database = Database(db)
    for root in targets:
        domain_id = database.upsert_domain(root)
        scan_id = database.record_scan(domain_id, saved["summary"],
                                       datetime.now(timezone.utc).isoformat())
        root_results = [r for r in results if r["subdomain"].endswith(root)]
        for r in root_results:
            database.upsert_subdomain(domain_id, r)
            if r["status"] in ("vulnerable", "needs_manual_verification"):
                database.record_finding(scan_id, r)
    console.print(f"[dim]Persisted to DB: {db}[/dim]")

    if dashboard:
        from . import web
        console.print(f"[dim]Dashboard: {web.save(database, dashboard)}[/dim]")

    if serve:
        from .api import create_app, serve as serve_api
        from .auth import Auth
        app = create_app(database, Auth(database), audit)
        console.print(f"[green]API on http://127.0.0.1:{serve} (docs at /docs)[/green]")
        serve_api(app, port=serve)
        return

    console.print(f"[dim]Summary: {saved['summary']}[/dim]")


@click.command()
@click.option("--db", default="scanner.db", help="Database path.")
@click.option("--backup", default=None, help="Backup the DB to this path and exit.")
def platform(db: str, backup: str | None) -> None:
    """Platform utilities: backup/restore the database."""
    database = Database(db)
    if backup:
        out = database.backup(backup)
        console.print(f"[green]Backup written: {out}[/green]")
    database.close()


@click.group()
def config() -> None:
    """Configuration management: show, validate, export, profile, backup."""


@config.command("show")
@click.option("--config", default="scanner/config.yaml")
def config_show(config: str) -> None:
    cfg = load_config(config)
    console.print(cfg.model_dump_json(indent=2))


@config.command("validate")
@click.option("--config", default="scanner/config.yaml")
def config_validate(config: str) -> None:
    try:
        load_config(config)
        console.print("[green]Config valid.[/green]")
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise SystemExit(1)


@config.command("export")
@click.option("--config", default="scanner/config.yaml")
@click.option("--out", required=True)
def config_export(config: str, out: str) -> None:
    from .config import export_config
    console.print(f"[green]Exported: {export_config(load_config(config), out)}[/green]")


@config.command("profile")
@click.option("--config", default="scanner/config.yaml")
@click.option("--profile", required=True, type=click.Choice(["fast", "normal", "deep"]))
@click.option("--kind", default="scan", type=click.Choice(["scan", "environment"]))
def config_profile(config: str, profile: str, kind: str) -> None:
    from .config import apply_profile
    import yaml
    data = yaml.safe_load(Path(config).read_text(encoding="utf-8"))
    merged = apply_profile(data, profile, kind)
    console.print(yaml.safe_dump(merged["settings"], sort_keys=False))


@config.command("backup")
@click.option("--config", default="scanner/config.yaml")
def config_backup(config: str) -> None:
    from .config import backup_config
    console.print(f"[green]Backup: {backup_config(config)}[/green]")


@click.group()
def db() -> None:
    """Database management: stats, health, backup, restore, purge."""


@db.command("stats")
@click.option("--db", default="scanner.db")
def db_stats(db: str) -> None:
    database = Database(db)
    console.print(database.stats())
    database.close()


@db.command("health")
@click.option("--db", default="scanner.db")
def db_health(db: str) -> None:
    database = Database(db)
    console.print(database.health_check())
    database.close()


@db.command("backup")
@click.option("--db", default="scanner.db")
@click.option("--out", required=True)
def db_backup(db: str, out: str) -> None:
    database = Database(db)
    console.print(f"[green]Backup: {database.backup(out)}[/green]")
    database.close()


@db.command("restore")
@click.option("--db", default="scanner.db")
@click.option("--src", required=True)
def db_restore(db: str, src: str) -> None:
    database = Database(db)
    database.restore(src)
    console.print(f"[green]Restored from {src}[/green]")
    database.close()


@db.command("purge")
@click.option("--db", default="scanner.db")
@click.option("--retention-days", type=int, required=True)
def db_purge(db: str, retention_days: int) -> None:
    database = Database(db)
    console.print(database.purge_old_scans(retention_days))
    database.close()


@click.group()
def report() -> None:
    """Reporting: render the dashboard from the database."""


@report.command("dashboard")
@click.option("--db", default="scanner.db")
@click.option("--out", required=True)
def report_dashboard(db: str, out: str) -> None:
    from . import web
    database = Database(db)
    console.print(f"[green]Dashboard: {web.save(database, out)}[/green]")
    database.close()


@click.group()
def cli() -> None:
    """Subdomain Takeover Scanner — enterprise CLI."""


@click.command()
@click.option("--db", default="scanner.db")
@click.option("--host", default="0.0.0.0")
@click.option("--port", default=8088, type=int)
def serve(db: str, host: str, port: int) -> None:
    """Serve the REST API (FastAPI/uvicorn)."""
    from .api import create_app, serve as serve_api
    from .auth import Auth
    database = Database(db)
    app = create_app(database, Auth(database), AuditLog("reports/audit.jsonl"))
    console.print(f"[green]API on http://{host}:{port} (docs at /docs)[/green]")
    serve_api(app, host=host, port=port)


@click.command()
@click.option("--db", default="scanner.db")
@click.option("--config", default="scanner/config.yaml")
@click.option("--worker-id", default=None)
@click.option("--max-jobs", default=1000, type=int)
def worker(db: str, config: str, worker_id: str | None, max_jobs: int) -> None:
    """Run a distributed worker that drains the queued scan jobs."""
    from .worker import Worker
    cfg = load_config(config)
    cfg_dict = cfg.model_dump()
    audit = AuditLog(cfg.settings.audit_log)
    report = Report(cfg.settings.report_dir)
    scope = Scope.from_config(cfg_dict)
    fpdb = FingerprintDB.from_config(cfg_dict)
    metrics = Metrics()
    database = Database(db)

    async def runner(root: str):
        return await scan_root(root, cfg_dict, scope, fpdb, audit, report,
                               metrics, cfg.settings.resume, None)

    w = Worker(database, runner, worker_id=worker_id)
    processed = w.run_until_empty(max_jobs=max_jobs)
    console.print(f"[green]Worker processed {processed} job(s).[/green]")
    database.close()


@click.command()
@click.option("--db", default="scanner.db", help="Database path.")
@click.option("--config", default="scanner/config.yaml", help="Config path.")
def health(db: str, config: str) -> None:
    """Show local resource, database and schema health (no network)."""
    from .resources import ResourceMonitor
    database = Database(db)
    mon = ResourceMonitor()
    sample = mon.sample()
    integ = database.integrity_check()
    console.print("[bold]System Health[/bold]")
    console.print(f"  CPU: {sample['cpu_percent']}% of {sample['cpu_cores']} cores")
    console.print(f"  Memory: {sample['memory_current_mb']} MB "
                  f"(peak {sample['memory_peak_mb']} MB)")
    console.print(f"  DB: {'[green]ok[/green]' if integ['ok'] else '[red]fail[/red]'} "
                  f"({integ['detail']}) schema v{database.schema_version()}")
    database.close()


@click.command()
@click.option("--config", default="scanner/config.yaml", help="Config path.")
@click.option("--db", default="scanner.db", help="Database path.")
@click.pass_context
def interactive(ctx: click.Context, config: str, db: str) -> None:
    """Interactive scan wizard (prompts for target and options)."""
    target = click.prompt("Target root domain")
    profile = click.prompt("Speed profile", type=click.Choice(["fast", "normal", "deep"]),
                           default="normal")
    passive = click.confirm("Passive discovery only?", default=True)
    output = click.prompt("Report output directory", default="reports")
    ctx.invoke(
        main, target=target, config=config, passive=passive, output=output,
        speed=profile, proxy=None, no_resume=False, metrics_port=None,
        monitor=False, notify=False, custom_fingerprints=None, db=db,
        dashboard=None, serve=None)


@click.group()
def tasks() -> None:
    """Distributed task queue and cron scheduler."""


@tasks.command("enqueue")
@click.option("--db", default="scanner.db")
@click.option("--name", required=True)
@click.option("--queue", default="default")
@click.option("--priority", type=int, default=0)
@click.option("--payload", default="{}")
def tasks_enqueue(db: str, name: str, queue: str, priority: int, payload: str) -> None:
    import json
    from .db import Database
    from .tasks import TaskQueue
    database = Database(db)
    q = TaskQueue(database)
    tid = q.enqueue(name, json.loads(payload), queue, priority)
    click.echo(f"enqueued task {tid} ({name}) on {queue}")
    database.close()


@tasks.command("worker")
@click.option("--db", default="scanner.db")
@click.option("--queue", default="default")
@click.option("--name", default="worker-1")
@click.option("--max-idle", type=int, default=1, help="Exit after N idle polls.")
def tasks_worker(db: str, queue: str, name: str, max_idle: int) -> None:
    from .db import Database
    from .tasks import TaskQueue, TaskWorker
    database = Database(db)
    q = TaskQueue(database)
    w = TaskWorker(q, name)
    processed = w.run_forever(queue, max_idle=max_idle)
    click.echo(f"processed {processed} task(s)")
    database.close()


@tasks.command("stats")
@click.option("--db", default="scanner.db")
def tasks_stats(db: str) -> None:
    import json
    from .db import Database
    from .tasks import TaskQueue
    database = Database(db)
    click.echo(json.dumps(TaskQueue(database).stats(), indent=2))
    database.close()


@tasks.command("schedule-add")
@click.option("--db", default="scanner.db")
@click.option("--name", required=True)
@click.option("--cron", required=True, help="5-field cron: min hour dom mon dow")
@click.option("--task", "task_name", required=True)
def tasks_schedule_add(db: str, name: str, cron: str, task_name: str) -> None:
    from .db import Database
    from .tasks import Scheduler, TaskQueue
    database = Database(db)
    sid = Scheduler(TaskQueue(database), database).add(name, cron, task_name)
    click.echo(f"schedule {sid} ({name}) -> {task_name} @ {cron}")
    database.close()


@tasks.command("schedule-list")
@click.option("--db", default="scanner.db")
def tasks_schedule_list(db: str) -> None:
    import json
    from .db import Database
    database = Database(db)
    click.echo(json.dumps(database.list_schedules(), indent=2))
    database.close()


@click.command()
@click.option("--db", default="scanner.db")
@click.option("--host", required=True)
@click.option("--source", default=None, help="crtsh|virustotal|shodan|censys|securitytrails")
@click.option("--refresh", is_flag=True, help="Ignore cached results.")
def intel(db: str, host: str, source: str | None, refresh: bool) -> None:
    """Query external intelligence sources for a host (opt-in)."""
    import json
    from .db import Database
    from .intel import Intel
    database = Database(db)
    if refresh:
        database.clear_intel(host, source)
    client = Intel(database)
    out = client.enumerate(host, [source] if source else None)
    click.echo(json.dumps(out, indent=2))
    client.close()
    database.close()


cli.add_command(main, name="scan")
cli.add_command(platform)
cli.add_command(config)
cli.add_command(db)
cli.add_command(report)
cli.add_command(serve)
cli.add_command(worker)
cli.add_command(health)
cli.add_command(interactive)
cli.add_command(tasks)
cli.add_command(intel)


if __name__ == "__main__":
    import sys
    known = {"scan", "platform", "config", "db", "report", "serve", "worker",
             "tasks", "intel"}
    if len(sys.argv) > 1 and sys.argv[1] in known:
        cli()
    else:
        main()