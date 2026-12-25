"""CLI entrypoint for the Subdomain Takeover Scanner (Phase 3)."""

from __future__ import annotations

import asyncio
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import click
from rich.console import Console
from rich.table import Table

from .cli.operations import (
    analytics,
    api_test,
    attack_paths,
    auth_profile,
    baseline,
    business_logic,
    clientside,
    cloud,
    dashboard,
    evasion,
    evidence,
    findings,
    graphql,
    historical,
    hunt,
    kb,
    mobile,
    monitor,
    oob,
    parameters,
    protocol,
    quality,
    reports,
    storage,
    supplychain,
    tech,
    timeline,
    vuln_chain,
)
from .cli.update_cli import (
    check_update_cmd,
    maybe_notify_update,
    rollback_cmd,
    update_cmd,
    version_cmd,
)
from .core.audit import AuditLog
from .core.config import load_config
from .core.db import Database, ProgramStatusError
from .core.metrics import Metrics
from .core.paths import default_config_path, default_db_path, is_frozen, user_log_dir
from .core.scope import ProgramScope, Scope, ScopeError, host_of
from .core.state import ScanState
from .discovery.discovery import discover
from .discovery.resolver import Resolver
from .platform.auth.authorization import AuthorizationError, enforce
from .platform.auth.claim import ClaimStore, ClaimVerifier
from .platform.infra.queue import ScanQueue, apply_speed
from .platform.ops.notify import Notifier
from .platform.ops.plugins import load_custom_fingerprints, load_fingerprint_plugins, merge
from .platform.vuln import accuracy as accuracy_mod
from .reporting.report import Report
from .risk import risk as risk_mod
from .risk.assets import AssetInventory
from .risk.monitor import Monitor
from .verify.fingerprints import FingerprintDB
from .verify.proof import ProofEngine
from .verify.validate import ValidationResult, Validator
from .verify.verifier import Verifier
from .version import VERSION

console = Console()


def _normalize_target(value: str) -> str:
    """Reduce a CLI target (URL or bare host) to its bare hostname."""
    return host_of(value) or value.strip().lower().rstrip(".")


def read_targets(target: str) -> list[str]:
    p = Path(target)
    if p.is_file():
        return [_normalize_target(line) for line in
                p.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [_normalize_target(target)]


def _prioritize_hosts(hosts, root: str,
                      limit: int | None = None) -> list[str]:
    """Order discovered hosts with the scan root first, then alphabetical.

    The root is always first so a small ``--limit`` keeps the explicitly
    requested target instead of whichever subdomain sorts first (e.g.
    ``backup.<root>``). The root is included even when discovery did not
    return it: the user asked for that host by name.
    """
    root_host = host_of(root) or root.strip().lower().rstrip(".")
    rest = sorted({h.lower().rstrip(".") for h in hosts} - {root_host})
    ordered = [root_host, *rest] if root_host else rest
    if limit:
        ordered = ordered[: int(limit)]
    return ordered


async def scan_root(root: str, cfg_dict: dict, scope: Scope, fpdb: FingerprintDB,
                    audit: AuditLog, report: Report, metrics: Metrics, resume: bool,
                    notifier: Notifier | None, run_dir: Path | None = None) -> list[dict]:
    scope.enforce(root)
    root = host_of(root) or root.lower().rstrip(".")
    console.print(f"[bold cyan]Scanning {root}[/bold cyan]")
    settings = cfg_dict["settings"]
    out_dir = run_dir or Path(settings["report_dir"])
    out_dir.mkdir(parents=True, exist_ok=True)
    resolver = Resolver(cfg_dict)
    wildcard = await resolver.detect_wildcard(root)
    if wildcard:
        console.print(f"[yellow]Wildcard DNS detected on {root} â€” ambiguous matches routed to manual review.[/yellow]")

    state = ScanState(root, settings["report_dir"])
    loaded = resume and state.load()
    if loaded:
        console.print(f"[dim]Resuming: {len(state.data['completed'])} hosts already done.[/dim]")

    hosts = await discover(root, cfg_dict, resolver, audit)
    hosts = {h.lower().rstrip(".") for h in hosts}
    root_host = host_of(root) or root.lower().rstrip(".")
    if root_host:
        hosts.add(root_host)
    if settings.get("enable_dns_deep", False):
        deep = await resolver.zone_transfer(root)
        deep += await resolver.nsec_walk(root)
        extra = {h.lower().rstrip(".") for h in deep if h.endswith(root)}
        if extra:
            console.print(f"[dim]DNS deep found {len(extra)} extra name(s).[/dim]")
            hosts |= extra
    metrics.inc("subdomains_discovered", len(hosts))
    console.print(f"Discovered [green]{len(hosts)}[/green] subdomains.")

    shard_count = int(settings.get("shard_count", 1) or 1)
    shard_index = int(settings.get("shard_index", 0) or 0)
    if shard_count > 1:
        ordered = sorted(hosts)
        hosts = {h for i, h in enumerate(ordered) if i % shard_count == shard_index}
        console.print(f"[dim]Shard {shard_index}/{shard_count}: {len(hosts)} host(s).[/dim]")

    host_limit = settings.get("host_limit")
    ordered_hosts = _prioritize_hosts(hosts, root, host_limit)
    if host_limit:
        hosts = set(ordered_hosts)
        console.print(f"[dim]Limited to {len(hosts)} host(s).[/dim]")

    table = Table(title="Discovered Subdomains", show_lines=False)
    table.add_column("#", style="dim", justify="right")
    table.add_column("Subdomain", style="cyan")
    preview = ordered_hosts if host_limit else sorted(hosts)
    for i, host in enumerate(preview[:50], 1):
        table.add_row(str(i), host)
    console.print(table)
    if len(preview) > 50:
        console.print(f"[dim]... {len(preview) - 50} more not shown.[/dim]")

    pending = [h for h in hosts if not (resume and state.is_done(h))]
    queue = ScanQueue(hosts=pending)

    progress_step = float(settings.get("progress_step", 1.0) or 1.0)
    last_pct = [-1.0]

    def _progress(stats) -> None:
        pct = stats.progress_pct
        if pct - last_pct[0] >= progress_step or stats.processed >= stats.total:
            last_pct[0] = pct
            console.print(f"[dim]Progress: {stats.processed}/{stats.total} "
                          f"({pct}%) failed={stats.failed}[/dim]")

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

    if settings.get("enable_san_promotion", True) and settings.get("enable_tls", True):
        seen = {r["subdomain"] for r in results}
        san_extra: set[str] = set()
        for r in results:
            for name in (r.get("tls") or {}).get("san", []) or []:
                name = name.lower().strip().rstrip(".")
                if name.endswith(root) and name not in seen and "*" not in name:
                    san_extra.add(name)
        if san_extra:
            console.print(f"[dim]TLS SANs promoted {len(san_extra)} new host(s).[/dim]")
            san_records = [await resolver.resolve_record(h) for h in sorted(san_extra)]
            results.extend(await verifier.run(san_records))

    if settings.get("enable_accuracy", True):
        baseline = await accuracy_mod.Baseline.build(root, resolver)
        scorer = accuracy_mod.AccuracyScorer(baseline)
        for r in results:
            scored = scorer.score(r)
            r["status"] = scored["status"]
            r["confidence"] = scored["confidence"]
            r["risk_score"] = scored["risk_score"]
            r["fp_reasons"] = scored["reasons"]
        if settings.get("accuracy_second_pass", False):
            results = await accuracy_mod.second_pass(results, verifier)
        console.print(f"[dim]Accuracy: {sum(1 for r in results if r['status']=='needs_manual_verification')} manual, "
                      f"{sum(1 for r in results if r.get('fp_reasons'))} adjusted.[/dim]")

    if settings.get("enable_validation", True):
        validator = Validator(
            history_dir=str(out_dir / "validation"),
            repeats=int(settings.get("validation_repeats", 2)),
            verifier=verifier)
        validations = await validator.run(results)
        val_dir = out_dir / "validation"
        val_dir.mkdir(parents=True, exist_ok=True)
        for v in validations:
            (val_dir / f"{v.subdomain.replace('/', '_')}.json").write_text(
                json.dumps({"subdomain": v.subdomain, "status": v.status,
                            "stable": v.stable, "repeats": v.repeats,
                            "content_changed": v.content_changed,
                            "evidence": v.evidence, "safe_poc": v.safe_poc,
                            "digest": Validator.digest(v)}, indent=2),
                encoding="utf-8")
        by_host = {v.subdomain: v for v in validations}
        for r in results:
            vr: ValidationResult | None = by_host.get(r["subdomain"])
            if vr is not None:
                r["validation"] = {
                    "stable": vr.stable, "repeats": vr.repeats,
                    "content_changed": vr.content_changed,
                    "evidence_digest": Validator.digest(vr),
                    "safe_poc": vr.safe_poc,
                }
        if validations:
            console.print(f"[dim]Validated {len(validations)} candidate(s); "
                          f"{sum(1 for v in validations if v.stable)} stable.[/dim]")

    proof_engine = ProofEngine()
    for r in results:
        proof = proof_engine.evaluate(r, r.get("validation"))
        r["proof"] = {"level": proof.level, "score": proof.score,
                      "reasons": proof.reasons}
    confirmed = sum(1 for r in results if r.get("proof", {}).get("level") == "confirmed")
    if results:
        console.print(f"[dim]Proof: {confirmed} confirmed, "
                      f"{sum(1 for r in results if r.get('proof',{}).get('level')=='probable')} probable.[/dim]")
        if confirmed:
            metrics.inc("proof_confirmed_total", confirmed)

    if settings.get("auto_claim", False):
        store = ClaimStore(out_dir / "claims")
        cver = ClaimVerifier(store, resolver=resolver)
        for r in results:
            if r.get("proof", {}).get("level") == "confirmed":
                c = cver.new_claim(r["subdomain"], r.get("matched_service"))
                r["claim"] = cver.instructions(c)
                if settings.get("auto_register", False):
                    from .platform.ops.register import register as do_register
                    res = do_register(c, r.get("matched_service"))
                    r["claim"]["registration"] = res.__dict__
                console.print(f"[yellow]Claim ready for {r['subdomain']}: "
                              f"publish TXT {c.token}[/yellow]")

    if settings.get("enable_risk", True):
        risk_mod.enrich(results)

    for r in results:
        state.mark_done(r["subdomain"], r)
    state.checkpoint()

    if settings.get("enable_assets", True):
        AssetInventory(str(out_dir)).record(root, results)

    if settings.get("enable_monitor", False):
        event = Monitor(str(out_dir)).diff(root, results)
        if event["new_takeover_risk"]:
            console.print(f"[red]New takeover risk: {event['new_takeover_risk']}[/red]")

    if notifier:
        for r in results:
            if r["status"] == "vulnerable":
                notifier.notify(r)

    confirmed = sum(1 for r in results if r["status"] == "vulnerable")
    console.print(f"[bold]Confirmed:[/bold] [green]{confirmed}[/green] vulnerable.")
    if run_dir is not None:
        local = Report(str(out_dir))
        local.save([root], results, 0.0)
        console.print(f"[dim]Reports saved to {out_dir}[/dim]")
    return results


@click.command()
@click.argument("target")
@click.option("--config", default="scanner/config.yaml", help="Path to config.yaml")
@click.option("--passive", is_flag=True, help="Passive discovery only (public logs).")
@click.option("--dns-deep", is_flag=True, help="Enable AXFR/NSEC DNS depth (best-effort).")
@click.option("--output", default=None, help="Report output directory.")
@click.option("--speed", type=click.Choice(["fast", "normal", "deep"]), default=None)
@click.option("--proxy", default=None, help="HTTP proxy URL.")
@click.option("--no-resume", is_flag=True, help="Ignore checkpoint and start fresh.")
@click.option("--metrics-port", type=int, default=None, help="Expose live Prometheus metrics on this port at /metrics.")
@click.option("--monitor", is_flag=True, help="Enable continuous-monitoring diff.")
@click.option("--notify", is_flag=True, help="Enable notifications on confirmed vulns.")
@click.option("--custom-fingerprints", default=None, help="Extra fingerprints YAML.")
@click.option("--wordlist", default=None, help="Override wordlist file for active discovery.")
@click.option("--authorize", is_flag=True, help="Assert you are authorized for the target.")
@click.option("--shard-index", type=int, default=None, help="This shard's index (0-based).")
@click.option("--shard-count", type=int, default=None, help="Total shards (1 = single node).")
@click.option("--no-validate", is_flag=True, help="Disable takeover validation pass.")
@click.option("--limit", type=int, default=None, help="Cap discovered hosts (small test runs).")
@click.option("--db", default="scanner.db", help="Database path (platform persistence).")
@click.option("--dashboard", default=None, help="Write HTML dashboard to this path.")
@click.option("--serve", type=int, default=None, help="Serve REST API on this port.")
@click.option("--program", "program_id", type=int, default=None,
              help="Attach scan to a program and build intelligence records.")
@click.option("--user-id", type=int, default=None,
              help="Enforce program RBAC for this user id.")
def main(target: str, config: str, passive: bool, dns_deep: bool, output: str | None,
         speed: str | None, proxy: str | None, no_resume: bool, metrics_port: int | None,
         monitor: bool, notify: bool, custom_fingerprints: str | None, wordlist: str | None, db: str,
         dashboard: str | None, serve: int | None, authorize: bool,
         shard_index: int | None, shard_count: int | None, no_validate: bool,
         limit: int | None, program_id: int | None,
         user_id: int | None) -> None:
    try:
        cfg = load_config(config)
    except ValueError as exc:
        console.print(f"[bold red]CONFIG ERROR:[/bold red]\n{exc}")
        raise SystemExit(1)

    settings = cfg.settings
    if passive:
        settings.passive_only = True
    if dns_deep:
        settings.enable_dns_deep = True
    if output:
        settings.report_dir = output
    if speed:
        settings.speed = speed
    if proxy:
        settings.proxy = proxy
    if wordlist:
        settings.wordlist_file = wordlist
    if shard_count:
        settings.shard_count = shard_count
    if shard_index is not None:
        settings.shard_index = shard_index
    if no_validate:
        settings.enable_validation = False
    if limit:
        settings.host_limit = limit
    if monitor:
        settings.enable_monitor = True
    if notify:
        settings.enable_notify = True
    resume = settings.resume and not no_resume

    cfg_dict = cfg.model_dump()
    cfg_dict["settings"] = apply_speed(cfg_dict["settings"], settings.speed)

    audit = AuditLog(settings.audit_log)
    report = Report(settings.report_dir)
    database = Database(db)
    scope: Scope | ProgramScope
    if program_id:
        try:
            database.ensure_program_active(program_id)
        except ProgramStatusError as exc:
            console.print(f"[bold red]PROGRAM STATUS ERROR:[/bold red] {exc}")
            database.close()
            raise SystemExit(1)
        scope = ProgramScope.from_rules(database.list_scope_rules(program_id))
        if user_id is not None:
            from .core.db import User
            role = "viewer"
            with database.session() as s:
                u = s.get(User, user_id)
                role = u.role if u else "viewer"
            database.ensure_program_access(program_id, user_id, "scan:run", role)
    else:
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
        from .core.metrics import serve_metrics
        metrics_server = serve_metrics(metrics, metrics_port)
        console.print(f"[green]Metrics on http://127.0.0.1:{metrics_port}/metrics[/green]")
    notifier = Notifier(cfg_dict, audit) if settings.enable_notify else None

    targets = read_targets(target)
    start = time.perf_counter()
    per_scan = bool(settings.get("per_scan_dirs", True))
    stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")

    def _run_dir(root: str) -> Path | None:
        if not per_scan:
            return None
        safe = root.lower().strip().rstrip(".").replace("/", "_").replace(":", "_")
        return Path(settings.report_dir) / "scans" / safe / stamp

    async def run() -> list[dict]:
        all_results = []
        for root in targets:
            try:
                if program_id:
                    database.ensure_program_active(program_id)
                    scope.enforce(root)
                    auth = None
                else:
                    auth = enforce(root, cfg_dict, "scan", authorized_flag=authorize)
                if auth is not None:
                    console.print(f"[dim]Authorized by '{auth.program}' "
                                  f"(roots={auth.roots}).[/dim]")
                all_results.extend(
                    await scan_root(root, cfg_dict, cast(Scope, scope), fpdb,
                                    audit, report, metrics, resume, notifier,
                                    _run_dir(root)))
            except AuthorizationError as exc:
                console.print(f"[bold red]AUTHORIZATION ERROR:[/bold red] {exc}")
                audit.write("authorization_error", root=root, error=str(exc))
            except ProgramStatusError as exc:
                console.print(f"[bold red]PROGRAM STATUS ERROR:[/bold red] {exc}")
                audit.write("program_status_error", root=root, error=str(exc))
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

    if program_id:
        from .platform.intel.intelligence import IntelStore
        from .platform.recon.asset_intel import AssetIntelligenceEngine

        intel_db = Database(db)
        store = IntelStore.for_program(intel_db, program_id)
        asset_engine = AssetIntelligenceEngine.for_program(intel_db, program_id)
        for root in targets:
            root_results = [r for r in results if r["subdomain"].endswith(root)]
            asset_engine.ingest_results(root, root_results)
            for r in root_results:
                r["intelligence"] = store.score(r["subdomain"])
        intel_db.close()
        console.print(f"[dim]Intelligence linked to program {program_id}.[/dim]")

    if per_scan:
        saved = {"summary": {
            "total": len(results),
            "candidates": sum(1 for r in results if r.get("matched_service")),
            "confirmed": sum(1 for r in results if r["status"] == "vulnerable"),
            "manual": sum(1 for r in results if r["status"] == "needs_manual_verification"),
            "elapsed": round(elapsed, 2),
        }}
        console.print(f"[bold]Reports:[/bold] per-scan under {Path(settings.report_dir) / 'scans'}")
    else:
        saved = report.save(targets, results, elapsed)
        console.print("[bold]Reports:[/bold] " + ", ".join(
            str(saved[k]) for k in ("json", "csv", "markdown", "html", "xml", "sarif") if k in saved))
    if program_id and saved.get("markdown"):
        report.append_program_timeline(str(saved["markdown"]), database, program_id)
    if program_id:
        report.save_asset_report(database, program_id)
        database.add_history(program_id, "report_generated",
                             _program_actor(user_id),
                             {"markdown": saved.get("markdown")})

    database = Database(db) if "database" not in locals() else database
    for root in targets:
        domain_id = database.upsert_domain(root)
        scan_id = database.record_scan(domain_id, saved["summary"],
                                       datetime.now(UTC).isoformat(),
                                       program_id=program_id)
        if program_id:
            database.add_history(program_id, "scan_completed",
                                 _program_actor(user_id),
                                 {"scan_id": scan_id, "root": root})
        root_results = [r for r in results if r["subdomain"].endswith(root)]
        if settings.get("enable_bulk_persist", True):
            for r in root_results:
                r["domain_id"] = domain_id
            database.bulk_add_subdomains(root_results)
            for r in root_results:
                if r["status"] in ("vulnerable", "needs_manual_verification"):
                    fid = database.record_finding(scan_id, r, program_id)
                    if program_id:
                        database.add_history(program_id, "finding_recorded",
                                             _program_actor(user_id),
                                             {"finding_id": fid,
                                              "subdomain": r["subdomain"]})
        else:
            for r in root_results:
                database.upsert_subdomain(domain_id, r)
                if r["status"] in ("vulnerable", "needs_manual_verification"):
                    fid = database.record_finding(scan_id, r, program_id)
                    if program_id:
                        database.add_history(program_id, "finding_recorded",
                                             _program_actor(user_id),
                                             {"finding_id": fid,
                                              "subdomain": r["subdomain"]})
    console.print(f"[dim]Persisted to DB: {db}[/dim]")

    retention = settings.get("retention_days")
    if retention:
        purged = database.purge_old_scans(int(retention))
        console.print(f"[dim]Retention: purged {purged}[/dim]")

    crawl_retention = settings.get("crawl_retention_days")
    if crawl_retention:
        purged = database.purge_crawl_data(int(crawl_retention))
        console.print(f"[dim]Crawler retention: purged {purged}[/dim]")

    if dashboard:
        from .reporting import web
        console.print(f"[dim]Dashboard: {web.save(database, dashboard)}[/dim]")

    if serve:
        from .platform.api.api import create_app
        from .platform.api.api import serve as serve_api
        from .platform.auth.auth import Auth
        app = create_app(database, Auth(database), audit)
        console.print(f"[green]API on http://127.0.0.1:{serve} (docs at /docs)[/green]")
        serve_api(app, port=serve)
        return

    console.print(f"[dim]Summary: {saved['summary']}[/dim]")
    database.close()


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


@config.command("preflight")
@click.option("--cert", default="deploy/nginx/certs/fullchain.pem",
              help="TLS certificate path to verify exists.")
@click.option("--key", default="deploy/nginx/certs/privkey.pem",
              help="TLS private key path to verify exists.")
@click.option("--skip-tls", is_flag=True, default=False,
              help="Skip TLS certificate existence checks.")
def config_preflight(cert: str, key: str, skip_tls: bool) -> None:
    """Fail if production secrets are missing or left at change-me defaults."""
    import os
    from pathlib import Path

    required = ["POSTGRES_PASSWORD", "SCANNER_JWT_SECRET",
                "SCANNER_ENCRYPTION_KEY", "SCANNER_REPORT_SECRET"]
    problems: list[str] = []
    for name in required:
        val = os.environ.get(name, "")
        if not val:
            problems.append(f"{name} is not set")
        elif val.startswith("change-me"):
            problems.append(f"{name} is still the change-me default")
    if not skip_tls:
        for label, p in (("cert", cert), ("key", key)):
            if not Path(p).is_file():
                problems.append(f"TLS {label} not found: {p}")
    if problems:
        for p in problems:
            console.print(f"[red]preflight: {p}[/red]")
        raise SystemExit(1)
    console.print("[green]Preflight OK: secrets set, TLS present.[/green]")


@config.command("export")
@click.option("--config", default="scanner/config.yaml")
@click.option("--out", required=True)
def config_export(config: str, out: str) -> None:
    from .core.config import export_config
    console.print(f"[green]Exported: {export_config(load_config(config), out)}[/green]")


@config.command("profile")
@click.option("--config", default="scanner/config.yaml")
@click.option("--profile", required=True, type=click.Choice(["fast", "normal", "deep"]))
@click.option("--kind", default="scan", type=click.Choice(["scan", "environment"]))
def config_profile(config: str, profile: str, kind: str) -> None:
    import yaml

    from .core.config import apply_profile
    data = yaml.safe_load(Path(config).read_text(encoding="utf-8"))
    merged = apply_profile(data, profile, kind)
    console.print(yaml.safe_dump(merged["settings"], sort_keys=False))


@config.command("backup")
@click.option("--config", default="scanner/config.yaml")
def config_backup(config: str) -> None:
    from .core.config import backup_config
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


@db.command("encrypt")
@click.option("--src", required=True)
@click.option("--out", required=True)
def db_encrypt(src: str, out: str) -> None:
    from .core.crypto_store import encrypt_file
    console.print(f"[green]Encrypted: {encrypt_file(src, out)}[/green]")


@db.command("decrypt")
@click.option("--src", required=True)
@click.option("--out", required=True)
def db_decrypt(src: str, out: str) -> None:
    from .core.crypto_store import decrypt_file
    console.print(f"[green]Decrypted: {decrypt_file(src, out)}[/green]")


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
    from .reporting import web
    database = Database(db)
    console.print(f"[green]Dashboard: {web.save(database, out)}[/green]")
    database.close()


@report.command("run-due")
@click.option("--db", default="scanner.db")
@click.option("--out", default=None, help="Report output directory.")
def report_run_due(db: str, out: str | None) -> None:
    """Run every due schedule (report tasks rendered from the database)."""
    import json as _json

    from .platform.infra.scheduler import run_due
    database = Database(db)
    report_dir = out or "reports"

    def _runner(task_name: str, payload: dict) -> dict:
        if task_name != "report":
            return {"skipped": task_name}
        pid = payload.get("program_id")
        if not pid:
            return {"skipped": "no program_id"}
        return Report(report_dir).save_asset_report(database, int(pid))

    results = run_due(database, _runner)
    for r in results:
        console.print(f"[green]{r['name']}[/green] {r['status']} "
                      f"{_json.dumps(r.get('result'), default=str)}")
    if not results:
        console.print("[dim]no due schedules[/dim]")
    database.close()


@click.group()
def schedule() -> None:
    """Manage scheduled tasks persisted in the database."""


@schedule.command("add")
@click.option("--name", required=True)
@click.option("--cron", default="", help="Display/recurring spec (e.g. 'every 1 h').")
@click.option("--task", "task_name", required=True)
@click.option("--payload", default="{}", help="JSON payload.")
@click.option("--next-run", default=None, help="ISO next-run timestamp.")
@click.option("--db", default="scanner.db")
def schedule_add(name: str, cron: str, task_name: str, payload: str,
                 next_run: str | None, db: str) -> None:
    import json as _json
    database = Database(db)
    data = _json.loads(payload or "{}")
    sid = database.add_schedule(name, cron, task_name, data, next_run)
    console.print(f"[green]schedule {sid}: {name} ({task_name})[/green]")
    database.close()


@schedule.command("list")
@click.option("--db", default="scanner.db")
def schedule_list(db: str) -> None:
    database = Database(db)
    for r in database.list_schedules():
        console.print(f"{r['id']:>3}  {r['name']:<20} {r['task_name']:<12} "
                      f"enabled={r['enabled']} next={r['next_run']}")
    database.close()


@schedule.command("enable")
@click.option("--name", required=True)
@click.option("--disable", is_flag=True, default=False)
@click.option("--db", default="scanner.db")
def schedule_enable(name: str, disable: bool, db: str) -> None:
    database = Database(db)
    database.set_schedule_enabled(name, not disable)
    console.print(f"[green]{name} {'disabled' if disable else 'enabled'}[/green]")
    database.close()


@schedule.command("rm")
@click.option("--name", required=True)
@click.option("--db", default="scanner.db")
def schedule_rm(name: str, db: str) -> None:
    database = Database(db)
    ok = database.delete_schedule(name)
    console.print(f"[green]removed {name}[/green]" if ok
                  else f"[yellow]no schedule {name}[/yellow]")
    database.close()


@schedule.command("run")
@click.option("--db", default="scanner.db")
def schedule_run(db: str) -> None:
    """Run all due schedules now."""
    from .platform.infra.scheduler import run_due
    database = Database(db)
    results = run_due(database, lambda t, p: {"task": t})
    for r in results:
        console.print(f"[green]{r['name']}[/green] {r['status']}")
    if not results:
        console.print("[dim]no due schedules[/dim]")
    database.close()


@click.group()
def apikey() -> None:
    """Manage API keys: migrate legacy plaintext keys and reset keys."""


@apikey.command("migrate")
@click.option("--db", default="scanner.db")
def apikey_migrate(db: str) -> None:
    """Hash any legacy plaintext API keys stored in the database."""
    database = Database(db)
    n = database.migrate_plaintext_keys()
    console.print(f"[green]migrated {n} plaintext key(s)[/green]")
    database.close()


@apikey.command("reset")
@click.option("--username", required=True)
@click.option("--key", required=True, help="New plaintext API key.")
@click.option("--db", default="scanner.db")
def apikey_reset(username: str, key: str, db: str) -> None:
    """Reset a user's API key to the hash of the supplied key."""
    database = Database(db)
    ok = database.reset_api_key(username, key)
    console.print(f"[green]reset key for {username}[/green]" if ok
                  else f"[yellow]no user {username}[/yellow]")
    database.close()


@click.group()
def queue() -> None:
    """Inspect and re-drive the persisted task queue / dead-letter set."""


@queue.command("dead")
@click.option("--queue", "queue_name", default=None,
              help="Filter to a single queue name.")
@click.option("--limit", default=50, show_default=True)
@click.option("--db", default="scanner.db")
def queue_dead(queue_name: str | None, limit: int, db: str) -> None:
    """List dead-letter (failed) tasks, newest first."""
    database = Database(db)
    rows = database.list_dead_tasks(queue_name, limit)
    if not rows:
        console.print("[dim]no dead tasks[/dim]")
    for r in rows:
        console.print(f"[red]{r['id']}[/red] {r.get('queue')} "
                      f"{r.get('task_name')} {r.get('error') or ''}")
    database.close()


@queue.command("requeue")
@click.argument("task_id", type=int)
@click.option("--db", default="scanner.db")
def queue_requeue(task_id: int, db: str) -> None:
    """Requeue a dead task for another attempt."""
    database = Database(db)
    ok = database.requeue_task(task_id)
    console.print(f"[green]requeued {task_id}[/green]" if ok
                  else f"[yellow]no dead task {task_id}[/yellow]")
    database.close()


@queue.command("cancel")
@click.argument("task_id", type=int)
@click.option("--reason", default="", help="Cancellation reason.")
@click.option("--db", default="scanner.db")
def queue_cancel(task_id: int, reason: str, db: str) -> None:
    """Cancel a queued task."""
    database = Database(db)
    ok = database.cancel_task(task_id, reason)
    console.print(f"[green]cancelled {task_id}[/green]" if ok
                  else f"[yellow]no task {task_id}[/yellow]")
    database.close()


# Merge bugcrowd per-finding report commands (spec 15) into the report group.
from .cli.operations import report as _report_bugcrowd

for _rc_name, _rc_cmd in _report_bugcrowd.commands.items():
    report.add_command(_rc_cmd, name=_rc_name)


@click.group()
def program() -> None:
    """Manage bug bounty programs and scope."""


def _program_actor(user_id: int | None) -> str:
    return f"user:{user_id}" if user_id is not None else "cli"


def _program_check(database, program_id: int, user_id: int | None,
                   permission: str | None = None) -> None:
    if user_id is None:
        return
    from .core.db import User
    role = "viewer"
    with database.session() as s:
        u = s.get(User, user_id)
        role = u.role if u else "viewer"
    database.ensure_program_access(program_id, user_id, permission, role)


@program.command("init")
@click.option("--name", required=True)
@click.option("--platform", default="private",
              type=click.Choice(["bugcrowd", "hackerone", "intigriti", "private"]))
@click.option("--url", default="")
@click.option("--notes", default="")
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_init(name: str, platform: str, url: str, notes: str,
                 user_id: int | None, db: str) -> None:
    database = Database(db)
    pid = database.create_program(name, platform, url, notes,
                                  actor=_program_actor(user_id),
                                  creator_user_id=user_id)
    console.print(f"[green]Program {pid}: {name} ({platform})[/green]")
    database.close()


@program.command("list")
@click.option("--status", default=None)
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_list(status: str | None, user_id: int | None, db: str) -> None:
    database = Database(db)
    if user_id is None:
        rows = database.list_programs(status)
    else:
        from .core.db import User
        role = "viewer"
        with database.session() as s:
            u = s.get(User, user_id)
            role = u.role if u else "viewer"
        rows = database.list_programs_for_user(user_id, role, status)
    for r in rows:
        console.print(f"{r['id']:>3}  {r['name']:<24} {r['platform']:<10} {r['status']}")
    database.close()


@program.command("show")
@click.argument("program_id", type=int)
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_show(program_id: int, user_id: int | None, db: str) -> None:
    database = Database(db)
    _program_check(database, program_id, user_id)
    p = database.get_program(program_id)
    if not p:
        raise click.ClickException("program not found")
    console.print(p)
    console.print("Scope:")
    for r in database.list_scope_rules(program_id):
        console.print(f"  {r['kind']:<5} {r['target_type']:<8} {r['value']}")
    database.close()


@program.command("set-status")
@click.argument("program_id", type=int)
@click.option("--status", required=True,
              type=click.Choice(["active", "paused", "closed"]))
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_set_status(program_id: int, status: str,
                       user_id: int | None, db: str) -> None:
    database = Database(db)
    _program_check(database, program_id, user_id, "scan:run")
    database.set_program_status(program_id, status, _program_actor(user_id))
    console.print(f"[green]Program {program_id} status={status}[/green]")
    database.close()


@program.command("export")
@click.argument("program_id", type=int)
@click.option("--out", default=None, help="Write JSON to this path.")
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_export(program_id: int, out: str | None,
                   user_id: int | None, db: str) -> None:
    database = Database(db)
    _program_check(database, program_id, user_id)
    data = database.export_program(program_id)
    if not data:
        raise click.ClickException("program not found")
    database.add_history(program_id, "program_exported",
                         _program_actor(user_id), {"out": out})
    data = database.export_program(program_id)
    text = json.dumps(data, indent=2, default=str)
    if out:
        Path(out).write_text(text, encoding="utf-8")
        console.print(f"[green]Program {program_id} exported to {out}[/green]")
    else:
        console.print(text)
    database.close()


@program.group("scope")
def program_scope() -> None:
    """Scope rules."""


@program_scope.command("add")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", type=click.Choice(["allow", "deny"]), default="allow")
@click.option("--type", "target_type", default="domain",
              type=click.Choice(["domain", "wildcard", "ip", "cidr", "api"]))
@click.option("--value", required=True)
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_scope_add(program_id: int, kind: str, target_type: str, value: str,
                      user_id: int | None, db: str) -> None:
    database = Database(db)
    _program_check(database, program_id, user_id, "scan:run")
    rid = database.add_scope_rule(program_id, kind, target_type, value,
                                  actor=_program_actor(user_id))
    console.print(f"[green]Rule {rid} added[/green]")
    database.close()


@program_scope.command("list")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_scope_list(program_id: int, user_id: int | None, db: str) -> None:
    database = Database(db)
    _program_check(database, program_id, user_id)
    for r in database.list_scope_rules(program_id):
        console.print(f"{r['id']:>3} {r['kind']:<5} {r['target_type']:<8} {r['value']}")
    database.close()


@program_scope.command("remove")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--rule-id", type=int, required=True)
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_scope_remove(program_id: int, rule_id: int,
                         user_id: int | None, db: str) -> None:
    database = Database(db)
    _program_check(database, program_id, user_id, "scan:run")
    ok = database.remove_scope_rule(program_id, rule_id,
                                    _program_actor(user_id))
    if not ok:
        raise click.ClickException("scope rule not found")
    console.print(f"[green]Rule {rule_id} removed[/green]")
    database.close()


@program.group("note")
def program_note() -> None:
    """Research notes."""


@program_note.command("add")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--body", required=True)
@click.option("--tag", "tag", multiple=True)
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_note_add(program_id: int, body: str, tag: tuple[str, ...],
                     user_id: int | None, db: str) -> None:
    database = Database(db)
    _program_check(database, program_id, user_id, "scan:run")
    nid = database.add_note(program_id, body, list(tag),
                            actor=_program_actor(user_id))
    console.print(f"[green]Note {nid} added[/green]")
    database.close()


@program_note.command("list")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_note_list(program_id: int, user_id: int | None, db: str) -> None:
    database = Database(db)
    _program_check(database, program_id, user_id)
    for n in database.list_notes(program_id):
        console.print(f"{n['id']:>3} {n['created_at']} tags={n['tags']} {n['body'][:80]}")
    database.close()


@program.command("history")
@click.argument("program_id", type=int)
@click.option("--user-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def program_history(program_id: int, user_id: int | None, db: str) -> None:
    database = Database(db)
    _program_check(database, program_id, user_id)
    for h in database.list_history(program_id):
        console.print(f"{h['id']:>3} {h['created_at']} {h['event']} by {h['actor']}")
    database.close()


@program.group("member")
def program_member() -> None:
    """Program membership."""


@program_member.command("add")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--user", "user_id", type=int, required=True)
@click.option("--role", default="researcher",
              type=click.Choice(["viewer", "researcher", "lead"]))
@click.option("--actor-id", type=int, default=None,
              help="Acting user id; must be a program lead.")
@click.option("--db", default="scanner.db")
def program_member_add(program_id: int, user_id: int, role: str,
                       actor_id: int | None, db: str) -> None:
    database = Database(db)
    _program_check(database, program_id, actor_id, "program:invite")
    mid = database.add_program_member(program_id, user_id, role)
    database.add_history(program_id, "member_added", _program_actor(actor_id),
                         {"user_id": user_id, "role": role})
    console.print(f"[green]Member {mid} added[/green]")
    database.close()


@click.group()
def team() -> None:
    """Manage teams and memberships."""


@team.command("create")
@click.option("--name", required=True)
@click.option("--org-id", type=int, required=True)
@click.option("--db", default="scanner.db")
def team_create(name: str, org_id: int, db: str) -> None:
    database = Database(db)

    from .core.db import Team
    with database.session() as s:
        t = Team(name=name, org_id=org_id)
        s.add(t)
        s.commit()
        console.print(f"[green]Team {t.id}: {name} (org={org_id})[/green]")
    database.close()


@team.command("list")
@click.option("--org-id", type=int, required=True)
@click.option("--db", default="scanner.db")
def team_list(org_id: int, db: str) -> None:
    database = Database(db)
    from sqlalchemy import select

    from .core.db import Team
    with database.session() as s:
        teams = s.execute(select(Team).where(Team.org_id == org_id)).scalars().all()
        for t in teams:
            console.print(f"{t.id:>3}  {t.name}")
    database.close()


@team.command("show")
@click.option("--team-id", type=int, required=True)
@click.option("--db", default="scanner.db")
def team_show(team_id: int, db: str) -> None:
    database = Database(db)
    from sqlalchemy import select

    from .core.db import Membership, Team
    with database.session() as s:
        t = s.get(Team, team_id)
        if not t:
            raise click.ClickException("team not found")
        console.print(f"Team: {t.name} (id={t.id}, org_id={t.org_id})")
        console.print("Members:")
        members = s.execute(select(Membership).where(Membership.team_id == team_id)).scalars().all()
        for m in members:
            console.print(f"  {m.username} ({m.permission})")
    database.close()


@team.command("add-member")
@click.option("--team-id", type=int, required=True)
@click.option("--username", required=True)
@click.option("--permission", default="viewer",
              type=click.Choice(["viewer", "researcher", "lead", "admin"]))
@click.option("--db", default="scanner.db")
def team_add_member(team_id: int, username: str, permission: str, db: str) -> None:
    database = Database(db)

    from .core.db import Membership
    with database.session() as s:
        m = Membership(team_id=team_id, username=username, permission=permission)
        s.add(m)
        s.commit()
        console.print(f"[green]Member {username} added to team {team_id} as {permission}[/green]")
    database.close()


@team.command("remove-member")
@click.option("--team-id", type=int, required=True)
@click.option("--username", required=True)
@click.option("--db", default="scanner.db")
def team_remove_member(team_id: int, username: str, db: str) -> None:
    database = Database(db)
    from sqlalchemy import select

    from .core.db import Membership
    with database.session() as s:
        m = s.execute(select(Membership).where(
            Membership.team_id == team_id, Membership.username == username)).scalar_one_or_none()
        if not m:
            raise click.ClickException("member not found")
        s.delete(m)
        s.commit()
        console.print(f"[green]Member {username} removed from team {team_id}[/green]")
    database.close()


@click.group()
def tenant() -> None:
    """Manage tenants and quotas."""


@tenant.command("create")
@click.option("--name", required=True)
@click.option("--settings", default="{}", help="JSON settings")
@click.option("--policy", default="{}", help="JSON policy")
@click.option("--quotas", default="{}", help="JSON quotas")
@click.option("--db", default="scanner.db")
def tenant_create(name: str, settings: str, policy: str, quotas: str, db: str) -> None:
    database = Database(db)
    import json
    tid = database.upsert_tenant(
        name,
        settings=json.loads(settings),
        policy=json.loads(policy),
        quotas=json.loads(quotas),
    )
    console.print(f"[green]Tenant {tid}: {name}[/green]")
    database.close()


@tenant.command("list")
@click.option("--db", default="scanner.db")
def tenant_list(db: str) -> None:
    database = Database(db)
    from sqlalchemy import select

    from .core.db import Tenant
    with database.session() as s:
        tenants = s.execute(select(Tenant)).scalars().all()
        for t in tenants:
            console.print(f"{t.id:>3}  {t.name:<24} created={t.created_at}")
    database.close()


@tenant.command("show")
@click.option("--name", required=True)
@click.option("--db", default="scanner.db")
def tenant_show(name: str, db: str) -> None:
    database = Database(db)
    t = database.get_tenant(name)
    if not t:
        raise click.ClickException("tenant not found")
    import json
    console.print(json.dumps(t, indent=2, default=str))
    database.close()


@tenant.command("usage")
@click.option("--name", required=True)
@click.option("--db", default="scanner.db")
def tenant_usage(name: str, db: str) -> None:
    database = Database(db)
    t = database.get_tenant(name)
    if not t:
        raise click.ClickException("tenant not found")
    usage = database.usage(t["id"])
    import json
    console.print(json.dumps(usage, indent=2, default=str))
    database.close()


@tenant.command("set-quota")
@click.option("--name", required=True)
@click.option("--quotas", required=True, help="JSON quotas")
@click.option("--db", default="scanner.db")
def tenant_set_quota(name: str, quotas: str, db: str) -> None:
    database = Database(db)
    import json
    database.upsert_tenant(name, quotas=json.loads(quotas))
    console.print(f"[green]Quotas updated for tenant {name}[/green]")
    database.close()


@tenant.command("record-usage")
@click.option("--name", required=True)
@click.option("--metric", required=True)
@click.option("--value", type=float, required=True)
@click.option("--db", default="scanner.db")
def tenant_record_usage(name: str, metric: str, value: float, db: str) -> None:
    database = Database(db)
    t = database.get_tenant(name)
    if not t:
        raise click.ClickException("tenant not found")
    database.record_usage(t["id"], metric, value)
    console.print(f"[green]Usage recorded: {metric}={value} for tenant {name}[/green]")
    database.close()


@click.group()
def network() -> None:
    """Enterprise network intelligence."""


@network.command("scan")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--target", required=True)
@click.option("--queue/--no-queue", "use_queue", default=True,
              help="Use the durable DB queue and async worker path.")
@click.option("--profile", default=None,
              help="Port profile: fast | common | extended | full.")
@click.option("--ports", default=None,
              help="Custom port spec, e.g. '22,80,8000-8010'.")
@click.option("--timeout", type=float, default=None)
@click.option("--concurrency", type=int, default=None)
@click.option("--udp/--no-udp", default=None, help="Enable UDP probing.")
@click.option("--authorize-ports", is_flag=True, default=False,
              help="Record explicit authorization for port scanning.")
@click.option("--resume-from", default=None,
              help="Port spec already probed in a prior run; skipped here.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def network_scan(program_id: int, target: str, use_queue: bool,
                 profile: str | None, ports: str | None,
                 timeout: float | None, concurrency: int | None,
                 udp: bool | None, authorize_ports: bool,
                 resume_from: str | None, config: str, db: str) -> None:
    """Run the full TCP/UDP network discovery engine."""
    from .platform.network import NetworkScanner
    from .platform.network.port_scanner import parse_port_spec
    database = Database(db)
    cfg = load_config(config).model_dump()
    overrides: dict = {}
    if timeout is not None:
        overrides["network_timeout"] = timeout
    if concurrency is not None:
        overrides["network_concurrency"] = concurrency
    if udp is not None:
        overrides["udp_enabled"] = udp
    if overrides:
        cfg = {**cfg, **overrides}
    engine = NetworkScanner.for_program(
        database, program_id, cfg,
        authorized=True if authorize_ports else None)
    collect_kwargs: dict = {}
    if profile:
        collect_kwargs["profile"] = profile
    if ports:
        collect_kwargs["ports"] = parse_port_spec(ports)
    if resume_from:
        collect_kwargs["resume_ports"] = set(parse_port_spec(resume_from))
    if use_queue:
        out = asyncio.run(engine.collect_queued(target, **collect_kwargs))
    else:
        out = asyncio.run(engine.collect(target, **collect_kwargs))
    console.print(f"[green]Network scan collected: {out}[/green]")
    database.close()


@network.command("services")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--source", default=None,
              help="Filter by source engine (for example naabu, nmap).")
@click.option("--db", default="scanner.db")
def network_services(program_id: int, asset: str | None, source: str | None,
                     db: str) -> None:
    """List discovered network services."""
    database = Database(db)
    rows = database.list_network_services(program_id, asset)
    if source:
        wanted = source.lower()
        rows = [r for r in rows
                if str(r.get("source") or "").lower() == wanted]
    for row in rows:
        console.print(f"{row['asset_value']:<32} {row['ip']:<16} "
                      f"{row['port']}/{row['protocol']:<3} "
                      f"{row['service']:<14} {row['risk_level']:<14} "
                      f"{row.get('source') or '-'}")
    database.close()


@network.command("exposures")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--db", default="scanner.db")
def network_exposures(program_id: int, asset: str | None, db: str) -> None:
    """List scored network exposures."""
    database = Database(db)
    for row in database.list_network_exposures(program_id, asset):
        console.print(f"{row['asset_value']:<32} {row['exposure_type']:<24} "
                      f"{row['severity']:<12} {row['score']}")
    database.close()


@network.command("ports")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--db", default="scanner.db")
def network_ports(program_id: int, asset: str | None, db: str) -> None:
    """List latest recorded port states (open/closed/filtered)."""
    database = Database(db)
    for row in database.list_port_scans(program_id, asset):
        console.print(f"{row['asset_value']:<32} {row['ip']:<16} "
                      f"{row['port']}/{row['protocol']:<3} "
                      f"{row['state']:<8} {row['service']:<14} "
                      f"{row['version']}")
    database.close()


@network.command("assets")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--db", default="scanner.db")
def network_assets(program_id: int, asset: str | None, db: str) -> None:
    """List discovered network hosts/IPs with first/last seen."""
    database = Database(db)
    rows = database.list_network_assets(program_id, limit=1000)
    if asset:
        rows = [r for r in rows if r.get("asset_value") == asset]
    for row in rows:
        console.print(f"{row['asset_value']:<32} {row['asset_type']:<6} "
                      f"asn={row.get('asn') or '-'} "
                      f"org={row.get('org') or '-'} "
                      f"first={row.get('first_seen')} "
                      f"last={row.get('last_seen')}")
    database.close()


@network.command("history")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--db", default="scanner.db")
def network_history(program_id: int, asset: str | None, db: str) -> None:
    """Show the discovery timeline and current per-port states."""
    database = Database(db)
    console.print("[green]Timeline[/green]")
    for row in database.list_network_timeline(program_id, asset):
        console.print(f"{row.get('created_at')} {row.get('event'):<18} "
                      f"{row.get('new_value') or ''}")
    latest: dict[tuple[str, str, int], dict] = {}
    for row in database.list_port_scans(program_id, asset):
        key = (row["asset_value"], row["protocol"], int(row["port"]))
        current = latest.get(key)
        if current is None or (row.get("last_seen") or "") >= (
                current.get("last_seen") or ""):
            latest[key] = row
    console.print("[green]Current port states[/green]")
    for (asset_value, proto, port), row in sorted(latest.items()):
        console.print(f"{asset_value:<32} {port}/{proto:<3} "
                      f"{row['state']:<8} {row['service']:<14} "
                      f"last={row.get('last_seen')}")
    database.close()


@click.group()
def contracts() -> None:
    """Universal module contracts: registry, capabilities, health."""


@contracts.command("list")
@click.option("--db", default="scanner.db")
@click.option("--category", default=None)
@click.option("--json", "as_json", is_flag=True)
def contracts_list(db: str, category: str | None, as_json: bool) -> None:
    """List registered module contracts."""
    import json as _json

    from .platform.contracts import ensure_builtins
    database = Database(db)
    try:
        rows = ensure_builtins(database).to_dict(database)
        if rows is None:
            rows = []
        if category:
            rows = [r for r in rows if r["category"] == category]  # type: ignore[var-annotated]
        if as_json:
            click.echo(_json.dumps(rows, default=str))
        else:
            for row in rows:
                console.print(
                    f"{row['name']:<34} {row['category']:<12} "
                    f"v{row['version']:<4} {row['purpose']}")
    finally:
        database.close()


@contracts.command("show")
@click.argument("name")
@click.option("--db", default="scanner.db")
def contracts_show(name: str, db: str) -> None:
    """Show one module contract as JSON."""
    import json as _json

    from .platform.contracts import ensure_builtins
    database = Database(db)
    try:
        contract = ensure_builtins(database).get(name)
        if contract is None:
            console.print(f"[red]unknown module contract: {name}[/red]")
            return
        click.echo(_json.dumps(contract.to_dict(), default=str, indent=2))
    finally:
        database.close()


@contracts.command("health")
@click.option("--db", default="scanner.db")
def contracts_health(db: str) -> None:
    """Show module health: status, last run, errors."""
    from .platform.contracts import ensure_builtins
    database = Database(db)
    try:
        health = ensure_builtins(database).health(database)
        for name in sorted(health):
            info = health[name]
            console.print(
                f"{name:<34} {info['status']:<12} "
                f"runs={info['executions']:<4} errors={info['errors']:<3} "
                f"last={info['last_run'] or '-'}")
            for reason in info.get("unreachable_reasons") or []:
                console.print(f"{'':<34} ! {reason}")
    finally:
        database.close()


@contracts.command("assess")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
@click.option("--no-record", is_flag=True)
@click.option("--json", "as_json", is_flag=True)
def contracts_assess(program_id: int, db: str, no_record: bool,
                     as_json: bool) -> None:
    """Reasoning assessment: known/unknown, gaps, next modules."""
    import json as _json

    from .platform.contracts.reasoning import AssessmentReasoner
    database = Database(db)
    try:
        result = AssessmentReasoner(database).assess(
            program_id, record=not no_record)
        if as_json:
            click.echo(_json.dumps(result, default=str, indent=2))
        else:
            console.print(
                f"[green]known[/green] {', '.join(result['known']) or '-'}")
            console.print(
                f"[green]ready modules[/green] "
                f"{', '.join(result['ready_modules'][:10])}")
            console.print(
                f"[green]validation queue[/green] "
                f"{len(result['validation_queue'])}")
            console.print(
                f"[green]open hypotheses[/green] "
                f"{len(result['open_hypotheses'])}")
            for gap in result["unknown_gaps"][:10]:
                console.print(
                    f"gap: {gap['module']} missing "
                    f"{', '.join(gap['missing'])}")
            for rec in result["recommendations"][:5]:
                console.print(
                    f"next: [{rec['priority']}] {rec['action']}")
    finally:
        database.close()


@contracts.command("plugins")
@click.argument("directory")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def contracts_plugins(directory: str, db: str, as_json: bool) -> None:
    """Load plugin modules from a directory into the registry."""
    import json as _json

    from .platform.contracts import ensure_builtins
    from .platform.contracts.plugins import load_plugins
    database = Database(db)
    try:
        registry = ensure_builtins(database)
        report = load_plugins(registry, directory)
        if as_json:
            click.echo(_json.dumps(report, default=str, indent=2))
        else:
            for name in report["loaded"]:
                console.print(f"[green]loaded[/green] {name}")
            for err in report["errors"]:
                console.print(f"[red]error[/red] {err['file']}: "
                              f"{err['error']}")
    finally:
        database.close()


@click.group()
def knowledge() -> None:
    """Shared assessment knowledge model."""


@knowledge.command("query")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", required=True)
@click.option("--asset", default=None)
@click.option("--limit", type=int, default=200)
@click.option("--db", default="scanner.db")
def knowledge_query(program_id: int, kind: str, asset: str | None,
                    limit: int, db: str) -> None:
    """Query the unified knowledge model by kind."""
    import json as _json

    from .platform.contracts import KnowledgeService
    database = Database(db)
    try:
        rows = KnowledgeService(database).query(
            program_id, kind, asset, limit=limit)
        console.print(f"[green]{len(rows)} {kind} record(s)[/green]")
        click.echo(_json.dumps(rows, default=str))
    finally:
        database.close()


@knowledge.command("contribute")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", required=True)
@click.option("--asset", required=True)
@click.option("--source", "source_module", required=True)
@click.option("--confidence", type=int, default=50)
@click.option("--data", default="{}")
@click.option("--db", default="scanner.db")
def knowledge_contribute(program_id: int, kind: str, asset: str,
                         source_module: str, confidence: int,
                         data: str, db: str) -> None:
    """Contribute one knowledge record as a module."""
    import json as _json

    from .platform.contracts import KnowledgeService
    database = Database(db)
    try:
        payload = _json.loads(data) if data else {}
        result = KnowledgeService(database).contribute(
            program_id, kind, asset, source_module,
            data=payload if isinstance(payload, dict) else {},
            confidence=confidence)
        click.echo(_json.dumps(result, default=str))
    finally:
        database.close()


@knowledge.command("snapshot")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def knowledge_snapshot(program_id: int, db: str) -> None:
    """Summarize current platform understanding for a program."""
    from .platform.contracts import KnowledgeService
    database = Database(db)
    try:
        snap = KnowledgeService(database).snapshot(program_id)
        console.print(f"[green]total knowledge records: "
                      f"{snap['total']}[/green]")
        for kind, section in snap["kinds"].items():
            console.print(f"{kind:<16} {section['count']}")
    finally:
        database.close()


@knowledge.command("history")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--kind", default=None)
@click.option("--limit", type=int, default=500)
@click.option("--db", default="scanner.db")
def knowledge_history(program_id: int, asset: str | None,
                      kind: str | None, limit: int, db: str) -> None:
    """Chronological knowledge history (timestamps + confidence)."""
    import json as _json

    from .platform.contracts import KnowledgeService
    database = Database(db)
    try:
        rows = KnowledgeService(database).history(
            program_id, asset=asset, kind=kind, limit=limit)
        console.print(f"[green]{len(rows)} history record(s)[/green]")
        click.echo(_json.dumps(rows, default=str))
    finally:
        database.close()


@knowledge.command("changes")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--since", required=True,
              help="ISO timestamp; list knowledge added at/after it")
@click.option("--kind", default=None)
@click.option("--db", default="scanner.db")
def knowledge_changes(program_id: int, since: str, kind: str | None,
                      db: str) -> None:
    """Change detection: knowledge added since a timestamp."""
    import json as _json

    from .platform.contracts import KnowledgeService
    database = Database(db)
    try:
        rows = KnowledgeService(database).changes_since(
            program_id, since, kind=kind)
        console.print(f"[green]{len(rows)} change(s) since {since}[/green]")
        click.echo(_json.dumps(rows, default=str))
    finally:
        database.close()


@click.group()
def email() -> None:
    """Email and domain metadata intelligence."""


@email.command("scan")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--target", required=True)
@click.option("--queue/--no-queue", "use_queue", default=True,
              help="Use the durable DB queue and async worker path.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def email_scan(program_id: int, target: str, use_queue: bool,
               config: str, db: str) -> None:
    """Collect mail routing, email authentication, and domain metadata."""
    from .platform.recon.email_intel import EmailIntelligenceEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = EmailIntelligenceEngine.for_program(database, program_id, cfg)
    if use_queue:
        out = asyncio.run(engine.collect(target))
    else:
        out = asyncio.run(engine.collect(target))
    console.print(f"[green]Email intelligence collected: {out}[/green]")
    database.close()


@email.command("infrastructure")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--domain", default=None)
@click.option("--db", default="scanner.db")
def email_infrastructure(program_id: int, domain: str | None, db: str) -> None:
    """List stored email infrastructure records."""
    database = Database(db)
    for row in database.list_email_infrastructure(program_id, domain):
        console.print(f"{row['domain']:<32} provider={row['provider'] or '-'} "
                      f"policy={row['policy'] or '-'} mx={len(row['mx'])}")
    database.close()


@email.command("findings")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--domain", default=None)
@click.option("--db", default="scanner.db")
def email_findings(program_id: int, domain: str | None, db: str) -> None:
    """List scored email security findings."""
    database = Database(db)
    for row in database.list_mail_security_findings(program_id, domain):
        console.print(f"{row['domain']:<32} {row['check']:<20} "
                      f"{row['severity']:<12} {row['score']}")
    database.close()


@email.command("metadata")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--domain", default=None)
@click.option("--db", default="scanner.db")
def email_metadata(program_id: int, domain: str | None, db: str) -> None:
    """List correlated domain metadata."""
    database = Database(db)
    for row in database.list_domain_metadata(program_id, domain):
        console.print(f"{row['domain']:<32} {row['registrar'] or '-':<24} "
                      f"{row['country'] or '-':<3} {row['asn'] or '-'}")
    database.close()


@email.command("history")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--domain", required=True)
@click.option("--db", default="scanner.db")
def email_history(program_id: int, domain: str, db: str) -> None:
    """List WHOIS history observations."""
    database = Database(db)
    for row in database.list_whois_history(program_id, domain):
        console.print(f"{row['observed_at']} registrar={row['registrar'] or '-'} "
                      f"country={row['country'] or '-'}")
    database.close()


@click.group("web-intel")
def web_intel() -> None:
    """Web content intelligence."""


@web_intel.command("scan")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--target", required=True)
@click.option("--queue/--no-queue", "use_queue", default=True,
              help="Use the durable DB queue and async worker path.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def web_intel_scan(program_id: int, target: str, use_queue: bool,
                   config: str, db: str) -> None:
    """Collect robots, sitemap, favicon, technology, and parameter facts."""
    from .platform.recon.web_content_intel import WebContentIntelligenceEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = WebContentIntelligenceEngine.for_program(database, program_id, cfg)
    if use_queue:
        out = asyncio.run(engine.collect_queued(target))
    else:
        out = asyncio.run(engine.collect(target))
    console.print(f"[green]Web intelligence collected: {out}[/green]")
    database.close()


@web_intel.command("parameters")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--type", "parameter_type", default=None)
@click.option("--db", default="scanner.db")
def web_intel_parameters(program_id: int, asset: str | None,
                         parameter_type: str | None, db: str) -> None:
    """List extracted and classified web parameters."""
    database = Database(db)
    for row in database.list_web_parameters(program_id, asset, parameter_type):
        console.print(f"{row['asset_value']:<24} {row['method']:<4} "
                      f"{row['name']:<24} {row['parameter_type']:<10} "
                      f"{row['location']}")
    database.close()


@web_intel.command("robots")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--db", default="scanner.db")
def web_intel_robots(program_id: int, asset: str | None, db: str) -> None:
    """List robots.txt allow/disallow entries."""
    database = Database(db)
    for row in database.list_robots_entries(program_id, asset):
        console.print(f"{row['asset_value']:<24} {row['entry_type']:<10} "
                      f"{row['path']:<32} {row['description']}")
    database.close()


@web_intel.command("sitemap")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--db", default="scanner.db")
def web_intel_sitemap(program_id: int, asset: str | None, db: str) -> None:
    """List sitemap URLs and change metadata."""
    database = Database(db)
    for row in database.list_sitemap_urls(program_id, asset):
        console.print(f"{row['asset_value']:<24} {row['change_type']:<8} "
                      f"{row['url']}")
    database.close()


@web_intel.command("favicons")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--db", default="scanner.db")
def web_intel_favicons(program_id: int, asset: str | None, db: str) -> None:
    """List favicon fingerprints and related domains."""
    database = Database(db)
    for row in database.list_favicon_fingerprints(program_id, asset):
        console.print(f"{row['asset_value']:<24} {row['sha256'][:16]} "
                      f"size={row['size']} tech={len(row['technology'])} "
                      f"related={len(row['related_domains'])}")
    database.close()


@web_intel.command("technologies")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--category", default=None)
@click.option("--db", default="scanner.db")
def web_intel_technologies(program_id: int, asset: str | None,
                           category: str | None, db: str) -> None:
    """List detected frameworks, CMS, JavaScript frameworks, and servers."""
    database = Database(db)
    for row in database.list_technology_stacks(program_id, asset, category):
        console.print(f"{row['asset_value']:<24} {row['category']:<22} "
                      f"{row['name']:<20} {row['version'] or '-'} "
                      f"confidence={row['confidence']}")
    database.close()


@click.group()
def crawl() -> None:
    """Professional job-backed web crawler."""


@crawl.command("run")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--seed", required=True)
@click.option("--auth-profile", default=None)
@click.option("--max-pages", type=int, default=None)
@click.option("--max-depth", type=int, default=None)
@click.option("--render-js/--no-render-js", default=None)
@click.option("--respect-robots/--ignore-robots", default=None)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def crawl_run(program_id: int, seed: str, auth_profile: str | None,
              max_pages: int | None, max_depth: int | None,
              render_js: bool | None, respect_robots: bool | None,
              config: str, db: str) -> None:
    """Crawl a program-scoped seed with durable job records."""
    from .platform.crawl import CrawlEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = CrawlEngine.for_program(database, program_id, cfg)
    out = asyncio.run(engine.crawl(
        seed, auth_profile=auth_profile, max_pages=max_pages,
        max_depth=max_depth, respect_robots=respect_robots,
        render_js=render_js))
    console.print(f"[green]Crawl complete: {out}[/green]")
    database.close()


@crawl.command("import")
@click.argument("kind", type=click.Choice(["sitemap", "archive"]),
                required=False, default="archive")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--path", required=True)
@click.option("--db", default="scanner.db")
def crawl_import(kind: str, program_id: int, path: str, db: str) -> None:
    """Import URLs from an archive JSON or sitemap XML."""
    from .platform.crawl import CrawlEngine
    database = Database(db)
    engine = CrawlEngine.for_program(database, program_id)
    out = (asyncio.run(engine.import_sitemap(path)) if kind == "sitemap"
           else asyncio.run(engine.import_archive(path)))
    console.print(f"[green]Crawl import complete: {out}[/green]")
    database.close()


@crawl.command("jobs")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def crawl_jobs(program_id: int, db: str) -> None:
    """List crawl jobs."""
    database = Database(db)
    for row in database.list_crawl_jobs(program_id):
        console.print(f"{row['id']:<6} {row['status']:<10} "
                      f"pages={row['pages']} urls={row['urls']} {row['seed']}")
    database.close()


@crawl.command("urls")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--job", "job_id", type=int, default=None)
@click.option("--db", default="scanner.db")
def crawl_urls(program_id: int, job_id: int | None, db: str) -> None:
    """List crawled URLs and evidence metadata."""
    database = Database(db)
    for row in database.list_crawl_urls(program_id, job_id):
        console.print(f"{row['id']:<6} d={row['depth']} p={row['priority']} "
                      f"{row['status']} {row['url']}")
    database.close()


@crawl.command("graph")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--job", "job_id", type=int, default=None)
@click.option("--output", default=None)
@click.option("--db", default="scanner.db")
def crawl_graph(program_id: int, job_id: int | None, output: str | None,
                db: str) -> None:
    """Export the crawl URL graph as JSON."""
    import json as _json

    from .platform.crawl import CrawlEngine
    database = Database(db)
    engine = CrawlEngine.for_program(database, program_id)
    graph = engine.export_graph(job_id)
    text = _json.dumps(graph, indent=2, default=str)
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
        console.print(f"[green]Crawl graph written to {output}[/green]")
    else:
        console.print(text)
    database.close()


@crawl.command("params")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--job", "job_id", type=int, default=None)
@click.option("--db", default="scanner.db")
def crawl_params(program_id: int, job_id: int | None, db: str) -> None:
    """List extracted parameters."""
    database = Database(db)
    for row in database.list_crawl_params(program_id, job_id):
        console.print(f"{row['url_id']:<6} {row['location']:<8} {row['name']}")
    database.close()


@crawl.command("forms")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--job", "job_id", type=int, default=None)
@click.option("--db", default="scanner.db")
def crawl_forms(program_id: int, job_id: int | None, db: str) -> None:
    """List extracted forms."""
    database = Database(db)
    for row in database.list_crawl_forms(program_id, job_id):
        console.print(f"{row['url_id']:<6} {row['method']:<6} "
                      f"{row['action']} fields={len(row['fields'])}")
    database.close()


@crawl.command("resume")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--job", "job_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def crawl_resume(program_id: int, job_id: int, db: str) -> None:
    """Resume a durable crawl job from pending URLs."""
    from .platform.crawler import CrawlerEngine
    database = Database(db)
    engine = CrawlerEngine.for_program(database, program_id)
    out = asyncio.run(engine.resume(job_id))
    console.print(f"[green]Crawl resumed: {out}[/green]")
    database.close()


@crawl.command("endpoints")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def crawl_endpoints(program_id: int, db: str) -> None:
    """List API endpoints discovered by crawling and JavaScript analysis."""
    database = Database(db)
    for row in database.list_api_endpoints(program_id):
        console.print(f"{row['method']:<6} {row['path']} "
                      f"auth={row['auth']} source={row['source']}")
    database.close()


@crawl.command("js")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def crawl_js(program_id: int, db: str) -> None:
    """List crawled JavaScript files and extracted facts."""
    database = Database(db)
    for row in database.list_js_files(program_id):
        console.print(f"{row['url']} size={row['size']} "
                      f"endpoints={len(row['endpoints'])} "
                      f"secrets={len(row['secrets'])}")
    database.close()


@crawl.command("tech")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def crawl_tech(program_id: int, db: str) -> None:
    """List technologies observed during crawling."""
    database = Database(db)
    for row in database.list_tech_hits(program_id):
        console.print(f"{row['asset_value']:<40} {row['technology']:<20} "
                      f"{row['source']}")
    database.close()


@crawl.command("enqueue")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--seed", required=True)
@click.option("--queue", default="crawler")
@click.option("--priority", type=int, default=0)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def crawl_enqueue(program_id: int, seed: str, queue: str, priority: int,
                  config: str, db: str) -> None:
    """Queue a durable crawler job for distributed workers."""
    from .platform.crawler import enqueue_crawl
    database = Database(db)
    cfg = load_config(config).model_dump()
    out = enqueue_crawl(database, program_id, seed, cfg, queue, priority)
    console.print(f"[green]Queued crawl: {out}[/green]")
    database.close()


@crawl.command("worker")
@click.option("--name", default="crawler-1")
@click.option("--queue", default="crawler")
@click.option("--max-idle", type=int, default=1)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def crawl_worker(name: str, queue: str, max_idle: int, config: str,
                 db: str) -> None:
    """Run a distributed crawler worker until the queue is idle."""
    from .platform.crawler import CrawlerTaskWorker
    database = Database(db)
    cfg = load_config(config).model_dump()
    worker = CrawlerTaskWorker(database, name, cfg)
    processed = worker.run_forever(queue, max_idle=max_idle)
    console.print(f"[green]Crawler worker processed {processed} task(s).[/green]")
    database.close()


@crawl.command("stats")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def crawl_stats(program_id: int, db: str) -> None:
    """Show crawler inventory and queue counters."""
    database = Database(db)
    console.print(database.crawler_stats(program_id))
    database.close()


@click.group()
def js() -> None:
    """JavaScript collection, endpoint/secret extraction, and source maps."""


@js.command("collect")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--job", "job_id", type=int, required=True)
@click.option("--limit", default=500, show_default=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def js_collect(program_id: int, job_id: int, limit: int, config: str,
               db: str) -> None:
    """Collect in-scope JavaScript URLs from a crawl job and analyze them."""
    from .platform.intel.js_intel import JsAnalyzer
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = JsAnalyzer.for_program(database, program_id, cfg)
    out = asyncio.run(engine.collect_job(job_id, limit=limit))
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@js.command("analyze")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--job", "job_id", type=int, default=None)
@click.option("--limit", default=500, show_default=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def js_analyze(program_id: int, job_id: int | None, limit: int, config: str,
               db: str) -> None:
    """Re-analyze stored JavaScript files and persist extracted evidence."""
    from .platform.intel.js_intel import JsAnalyzer
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = JsAnalyzer.for_program(database, program_id, cfg)
    out = asyncio.run(engine.analyze(job_id=job_id, limit=limit))
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@js.command("secrets")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", default=None)
@click.option("--limit", default=1000, show_default=True)
@click.option("--db", default="scanner.db")
def js_secrets(program_id: int, kind: str | None, limit: int, db: str) -> None:
    """List redacted JavaScript secret candidates."""
    database = Database(db)
    rows = database.list_js_secrets(program_id, kind=kind, limit=limit)
    console.print(json.dumps(rows, indent=2, default=str))
    database.close()


@js.command("dom")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--type", "type_", default=None,
              help="source, sink, or flow (wired source->sink)")
@click.option("--limit", default=1000, show_default=True)
@click.option("--db", default="scanner.db")
def js_dom(program_id: int, type_: str | None, limit: int, db: str) -> None:
    """List DOM-XSS sources, sinks, and wired flows found in stored JS."""
    database = Database(db)
    rows = database.list_js_dom_findings(program_id, type=type_, limit=limit)
    console.print(json.dumps(rows, indent=2, default=str))
    database.close()


@click.group()
def api() -> None:
    """API specification import, discovery, and security testing."""


@api.command("import")
@click.option("--spec", required=True, help="OpenAPI, Postman, or GraphQL SDL file.")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--source", default=None, help="Source label or URL.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def api_import(spec: str, program_id: int, source: str | None, config: str,
               db: str) -> None:
    """Import an API specification and normalize its endpoints."""
    from .platform.vuln.api_testing import ApiTestingEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = ApiTestingEngine.for_program(database, program_id, cfg)
    out = engine.import_spec(spec, source=source)
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@api.command("discover")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--job", "job_id", type=int, default=None)
@click.option("--limit", default=500, show_default=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def api_discover(program_id: int, job_id: int | None, limit: int, config: str,
                 db: str) -> None:
    """Discover API endpoints from crawl URLs and JavaScript evidence."""
    from .platform.vuln.api_testing import ApiTestingEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = ApiTestingEngine.for_program(database, program_id, cfg)
    out = engine.discover(job_id=job_id, limit=limit)
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@api.command("test")
@click.option("--kind", required=True,
              type=click.Choice(["idor", "bola", "ratelimit", "massassign",
                                 "sensitive", "graphql"]))
@click.option("--program", "program_id", type=int, required=True)
@click.option("--endpoint", "endpoint_ids", type=int, multiple=True)
@click.option("--identity", "identities", multiple=True,
              help="Authorized crawl session name; repeat for two-user tests.")
@click.option("--limit", default=100, show_default=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--authorize", is_flag=True,
              help="Assert explicit authorization for the in-scope API.")
def api_test_cmd(kind: str, program_id: int, endpoint_ids: tuple[int, ...],
             identities: tuple[str, ...], limit: int, config: str, db: str,
             authorize: bool) -> None:
    """Run bounded, evidence-producing API assistance checks."""
    if not authorize:
        raise click.ClickException(
            "API testing requires --authorize and matching program scope")
    from .platform.vuln.api_testing import ApiTestingEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = ApiTestingEngine.for_program(database, program_id, cfg)
    out = asyncio.run(engine.run_tests(
        kind, endpoint_ids=list(endpoint_ids) or None, limit=limit,
        authorized=True, identities=list(identities)))
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


def _access_json(value: str | None):
    if not value:
        return None
    path = Path(value)
    text = path.read_text(encoding="utf-8") if path.exists() else value
    return json.loads(text)


@click.group()
def access() -> None:
    """Access-control profiles, differential tests, and permission mapping."""


@access.command("profile")
@click.argument("action", type=click.Choice(["add", "list"]))
@click.option("--program", "program_id", type=int, required=True)
@click.option("--name", default="")
@click.option("--role", default="user")
@click.option("--user-ref", default="")
@click.option("--cookies", default=None, help="Cookie JSON or path to JSON file.")
@click.option("--storage-state", default=None,
              help="Storage-state JSON or path to JSON file.")
@click.option("--scope", "scopes", multiple=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def access_profile(action: str, program_id: int, name: str, role: str,
                   user_ref: str, cookies: str | None,
                   storage_state: str | None, scopes: tuple[str, ...],
                   config: str, db: str) -> None:
    """Add or list encrypted authorized access profiles."""
    from .platform.vuln.access_control import AccessTestingEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = AccessTestingEngine.for_program(database, program_id, cfg)
    if action == "list":
        console.print(json.dumps(database.list_auth_profiles(program_id),
                                 indent=2, default=str))
        database.close()
        return
    if not name:
        raise click.ClickException("--name is required for profile add")
    out = engine.add_profile(name, role, user_ref,
                             cookies=_access_json(cookies),
                             storage_state=_access_json(storage_state),
                             scopes=list(scopes))
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@access.command("test")
@click.option("--kind", required=True,
              type=click.Choice(["horizontal", "vertical", "idor", "bola"]))
@click.option("--program", "program_id", type=int, required=True)
@click.option("--endpoint", "endpoint_ids", type=int, multiple=True)
@click.option("--profile", "profile_names", multiple=True,
              help="Authorized profile name; repeat for two-profile tests.")
@click.option("--limit", default=100, show_default=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--authorize", is_flag=True,
              help="Assert explicit authorization for the in-scope API.")
def access_test(kind: str, program_id: int, endpoint_ids: tuple[int, ...],
                profile_names: tuple[str, ...], limit: int, config: str,
                db: str, authorize: bool) -> None:
    """Run differential access-control tests with evidence."""
    if not authorize:
        raise click.ClickException(
            "access testing requires --authorize and matching program scope")
    from .platform.vuln.access_control import AccessTestingEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = AccessTestingEngine.for_program(database, program_id, cfg)
    out = asyncio.run(engine.run_tests(
        kind, endpoint_ids=list(endpoint_ids) or None, limit=limit,
        authorized=True, profile_names=list(profile_names)))
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@access.command("map")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def access_map(program_id: int, config: str, db: str) -> None:
    """Rebuild the observed role/endpoint permission matrix."""
    from .platform.vuln.access_control import AccessTestingEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = AccessTestingEngine.for_program(database, program_id, cfg)
    console.print(json.dumps(engine.rebuild_permission_map(), indent=2,
                             default=str))
    database.close()


@click.group()
def auth() -> None:
    """Authentication flow, session, OAuth, MFA, and JWT analysis."""


@auth.command("analyze")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--flow", required=True,
              help="Flow JSON object or path to a JSON file.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def auth_analyze(program_id: int, flow: str, config: str, db: str) -> None:
    """Capture and analyze a non-destructive authentication flow."""
    from .platform.vuln.auth_security import AuthSecurityEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = AuthSecurityEngine.for_program(database, program_id, cfg)
    payload = _access_json(flow) or {}
    captured = engine.capture_flow(
        str(payload.get("kind") or "login"),
        str(payload.get("url") or ""),
        list(payload.get("steps") or []))
    out = engine.analyze_flow(int(captured["id"]))
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@auth.command("jwt")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--token-file", required=True,
              help="File containing the JWT; the raw token is never stored.")
@click.option("--secret", default=None,
              help="Optional verification secret; never a cracking oracle.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def auth_jwt(program_id: int, token_file: str, secret: str | None, config: str,
             db: str) -> None:
    """Analyze JWT metadata and claims without storing the raw token."""
    from .platform.vuln.auth_security import AuthSecurityEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = AuthSecurityEngine.for_program(database, program_id, cfg)
    token = Path(token_file).read_text(encoding="utf-8").strip()
    out = engine.analyze_jwt(token, secret=secret)
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@auth.command("flows")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", default=None)
@click.option("--limit", default=100, show_default=True)
@click.option("--db", default="scanner.db")
def auth_flows(program_id: int, kind: str | None, limit: int, db: str) -> None:
    """List captured authentication flows."""
    database = Database(db)
    console.print(json.dumps(
        database.list_auth_flows(program_id, kind=kind, limit=limit),
        indent=2, default=str))
    database.close()


@click.group()
def vuln() -> None:
    """Vulnerability research assistance (evidence-driven, non-destructive)."""


@vuln.command("scan")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--class", "vuln_class", required=True,
              type=click.Choice(["xss", "sqli", "ssti", "ssrf", "redirect",
                                 "upload", "traversal"]))
@click.option("--location", required=True,
              help="Target URL (scope-enforced, http(s) only).")
@click.option("--param", default=None, help="Query/body parameter to inject.")
@click.option("--method", default="GET", show_default=True)
@click.option("--body", default=None, help="Raw request body for non-GET.")
@click.option("--baseline-file", default=None,
              help="JSON file with a captured baseline response dict.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def vuln_scan(program_id: int, vuln_class: str, location: str, param: str | None,
              method: str, body: str | None, baseline_file: str | None,
              config: str, db: str) -> None:
    """Run evidence-driven, non-destructive vulnerability checks."""
    from .platform.vuln.vuln_research import VulnResearchEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = VulnResearchEngine.for_program(database, program_id, cfg)
    baseline = None
    if baseline_file:
        baseline = json.loads(Path(baseline_file).read_text(encoding="utf-8"))
    out = engine.scan(vuln_class, location, param=param, method=method,
                      body=body, baseline=baseline)
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@vuln.command("audit")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--location", required=True,
              help="Target URL (scope-enforced, http(s) only).")
@click.option("--param", default=None, help="Query/body parameter to inject.")
@click.option("--class", "vuln_classes", multiple=True,
              type=click.Choice(["xss", "sqli", "nosql", "ssti", "ldap",
                                 "command", "xxe", "ssrf", "redirect",
                                 "upload", "traversal"]),
              help="Vuln class to audit (repeatable). Default: injection classes.")
@click.option("--method", default="GET", show_default=True)
@click.option("--body", default=None, help="Raw request body for non-GET.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def vuln_audit(program_id: int, location: str, param: str | None,
               vuln_classes: tuple, method: str, body: str | None,
               config: str, db: str) -> None:
    """Run the injection audit (all classes) for one parameter."""
    from .platform.vuln.vuln_research import INJECTION_CLASSES, VulnResearchEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = VulnResearchEngine.for_program(database, program_id, cfg)
    classes = list(vuln_classes) or list(INJECTION_CLASSES)
    out = engine.audit(location, param=param, classes=classes,
                       method=method, body=body)
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@vuln.command("active-confirm")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--class", "vuln_classes", multiple=True,
              type=click.Choice(["xss", "sqli", "nosql", "ssti", "ldap",
                                 "command", "xxe", "ssrf", "redirect",
                                 "upload", "traversal"]),
              help="Vuln class to confirm (repeatable). Default: injection classes.")
@click.option("--limit", default=100, show_default=True,
              help="Max discovered parameters to audit.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def vuln_active_confirm(program_id: int, vuln_classes: tuple, limit: int,
                        config: str, db: str) -> None:
    """Confirm discovered injection points (active confirmation pass)."""
    from .platform.vuln.vuln_research import VulnResearchEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = VulnResearchEngine.for_program(database, program_id, cfg)
    # No explicit --class: per-parameter smart class selection.
    classes = list(vuln_classes) or None
    out = engine.audit_discovered(classes=classes, limit=limit)
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@vuln.command("show")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--class", "vuln_class", default=None)
@click.option("--status", default=None)
@click.option("--limit", default=100, show_default=True)
@click.option("--db", default="scanner.db")
def vuln_show(program_id: int, vuln_class: str | None, status: str | None,
              limit: int, db: str) -> None:
    """List recorded vulnerability candidates."""
    database = Database(db)
    console.print(json.dumps(
        database.list_vuln_candidates(program_id, vuln_class=vuln_class,
                                      status=status, limit=limit),
        indent=2, default=str))
    database.close()


@click.group()
def browser() -> None:
    """Browser automation: sessions, workflows, recording and replay."""


@browser.command("session")
@click.argument("action", type=click.Choice(["new"]))
@click.option("--program", "program_id", type=int, required=True)
@click.option("--profile", "profile_id", type=int, default=None)
@click.option("--storage-file", default=None,
              help="JSON storage-state file to encrypt into the session.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def browser_session(action: str, program_id: int, profile_id: int | None,
                    storage_file: str | None, config: str, db: str) -> None:
    """Create a browser session with encrypted storage state."""
    from .platform.ops.browser_automation import BrowserAutomationEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = BrowserAutomationEngine.for_program(database, program_id, cfg)
    storage = None
    if storage_file:
        storage = json.loads(Path(storage_file).read_text(encoding="utf-8"))
    out = engine.new_session(profile_id=profile_id, storage_state=storage)
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@browser.command("record")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--name", required=True)
@click.option("--actions", required=True,
              help="JSON file with a list of action steps.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def browser_record(program_id: int, name: str, actions: str, config: str,
                   db: str) -> None:
    """Persist a recorded workflow from a JSON action list."""
    from .platform.ops.browser_automation import BrowserAutomationEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = BrowserAutomationEngine.for_program(database, program_id, cfg)
    steps = json.loads(Path(actions).read_text(encoding="utf-8"))
    out = engine.record(name, list(steps or []))
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@browser.command("run")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--workflow", "workflow_id", type=int, default=None)
@click.option("--session", "session_id", type=int, default=None)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def browser_run(program_id: int, workflow_id: int | None,
                session_id: int | None, config: str, db: str) -> None:
    """Replay a recorded workflow and emit evidence events."""
    from .platform.ops.browser_automation import BrowserAutomationEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = BrowserAutomationEngine.for_program(database, program_id, cfg)
    out = engine.run(workflow_id=workflow_id, session_id=session_id)
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@browser.command("show")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--limit", default=50, show_default=True)
@click.option("--db", default="scanner.db")
def browser_show(program_id: int, limit: int, db: str) -> None:
    """List browser sessions, runs, and workflows."""
    database = Database(db)
    out = {
        "sessions": database.list_browser_sessions(program_id, limit=limit),
        "runs": database.list_browser_runs(program_id, limit=limit),
        "workflows": database.list_workflows(program_id, limit=limit),
    }
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@click.group()
def http() -> None:
    """HTTP security analysis and baseline diffing."""


@http.command("analyze")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--job", "job_id", type=int, required=True)
@click.option("--limit", default=500, show_default=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def http_analyze(program_id: int, job_id: int, limit: int, config: str,
                 db: str) -> None:
    """Analyze crawl responses and persist HTTP observations."""
    from .platform.recon.http_intel import HttpAnalysisEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = HttpAnalysisEngine.for_program(database, program_id, cfg)
    out = asyncio.run(engine.analyze_job(job_id, limit=limit))
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@http.command("diff")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--baseline", "baseline_id", type=int, required=True)
@click.option("--job", "job_id", type=int, default=None)
@click.option("--db", default="scanner.db")
def http_diff(program_id: int, baseline_id: int, job_id: int | None,
              db: str) -> None:
    """Create a current baseline and diff it against a stored baseline."""
    from .platform.recon.http_intel import HttpAnalysisEngine
    database = Database(db)
    engine = HttpAnalysisEngine.for_program(database, program_id)
    out = engine.diff(baseline_id, job_id=job_id)
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@click.group()
def recon() -> None:
    """Reconnaissance intelligence modules."""


@recon.command("ports")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--target", required=True)
@click.option("--queue/--no-queue", "use_queue", default=True,
              help="Use the durable DB queue and async worker path.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def recon_ports(program_id: int, target: str, use_queue: bool,
                config: str, db: str) -> None:
    """Collect port, service, TLS, and network exposure facts."""
    from .platform.recon.network_intel import NetworkEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = NetworkEngine.for_program(database, program_id, cfg)
    if use_queue:
        out = asyncio.run(engine.collect_queued(target))
    else:
        out = asyncio.run(engine.collect(target))
    console.print(f"[green]Network intelligence collected: {out}[/green]")
    database.close()


@recon.command("run")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--root", required=True)
@click.option("--mode", type=click.Choice(["passive", "active", "full"]),
              default="passive")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--queue", is_flag=True, default=False)
def recon_run(program_id: int, root: str, mode: str, config: str,
              db: str, queue: bool) -> None:
    """Run multi-source reconnaissance with provenance."""
    database = Database(db)
    cfg = load_config(config).model_dump()
    try:
        from .engine_ecosystem.recon_pipeline import ReconPipeline

        pipeline = ReconPipeline(database, program_id, cfg)
        result = asyncio.run(pipeline.run([root], mode))
        console.print(f"[green]Recon complete ({mode}): {result.total} assets[/green]")
        for summary in result.engines:
            console.print(
                f"  - {summary.engine_id}: {summary.status} "
                f"({summary.count} results)"
            )
            for err in summary.errors[:5]:
                console.print(f"[red]    error: {err}[/red]")
        if result.merged:
            console.print(
                f"  merged: {len(result.merged)} assets "
                f"(+{result.diff.get('added_count', 0)} / "
                f"-{result.diff.get('removed_count', 0)} / "
                f"~{result.diff.get('changed_count', 0)})"
            )
        for err in result.errors:
            console.print(f"[yellow]warning: {err}[/yellow]")
        if not result.ok:
            raise SystemExit(1)
    finally:
        database.close()


@recon.command("sources")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", default=None,
              help="Filter by source kind (for example amass, nuclei, nmap).")
@click.option("--db", default="scanner.db")
def recon_sources(program_id: int, kind: str | None, db: str) -> None:
    """List reconnaissance source runs."""
    database = Database(db)
    rows = database.list_recon_sources(program_id)
    if kind:
        wanted = kind.lower()
        rows = [r for r in rows if str(r.get("kind") or "").lower() == wanted]
    for row in rows:
        console.print(f"{row['id']:<6} {row['kind']:<14} {row['status']:<10} "
                      f"results={row['result_count']} {row['query']}")
    database.close()


@recon.command("results")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", default=None,
              help="Filter by source kind (for example amass, nuclei, nmap).")
@click.option("--source-id", type=int, default=None)
@click.option("--search", default=None,
              help="Text filter over asset and raw result data.")
@click.option("--limit", type=int, default=500)
@click.option("--db", default="scanner.db")
def recon_results(program_id: int, kind: str | None, source_id: int | None,
                  search: str | None, limit: int, db: str) -> None:
    """List reconnaissance results from every engine source."""
    database = Database(db)
    try:
        sources = {r["id"]: r for r in
                   database.list_recon_sources(program_id, limit=1000)}
        rows = database.list_recon_results(
            program_id, source_id=source_id, limit=max(500, min(limit * 10, 5000)))
        if kind:
            wanted = kind.lower()
            rows = [r for r in rows
                    if str(sources.get(r.get("source_id"), {}).get("kind")
                           or "").lower() == wanted]
        if search:
            needle = search.lower()
            rows = [r for r in rows
                    if needle in str(r.get("asset_value") or "").lower()
                    or needle in json.dumps(r.get("raw") or {}, default=str).lower()]
        for row in rows[:limit]:
            source_kind = sources.get(row.get("source_id"), {}).get("kind") or "-"
            raw = row.get("raw") or {}
            excerpt = json.dumps(raw, default=str)
            if len(excerpt) > 120:
                excerpt = excerpt[:117] + "..."
            console.print(f"{row['id']:<6} {str(source_kind):<13} "
                          f"{row.get('asset_value') or '-':<32} "
                          f"conf={row.get('confidence', '-')} {excerpt}")
    finally:
        database.close()


@recon.command("import")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--path", required=True)
@click.option("--db", default="scanner.db")
def recon_import(program_id: int, path: str, db: str) -> None:
    """Import reconnaissance assets from JSON."""
    from .engine_ecosystem.recon_pipeline import import_recon_results
    database = Database(db)
    out = import_recon_results(database, program_id, path)
    console.print(f"[green]Recon import complete: {out}[/green]")
    database.close()


@recon.command("export")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--root", required=True)
@click.option("--out-dir", required=True)
@click.option("--db", default="scanner.db")
def recon_export(program_id: int, root: str, out_dir: str, db: str) -> None:
    """Export a recon job manifest, raw source JSON, and diff."""
    from .engine_ecosystem.recon_pipeline import export_recon
    database = Database(db)
    out = export_recon(database, program_id, root, out_dir)
    console.print(f"[green]Recon evidence exported: {out}[/green]")
    database.close()


@recon.command("import-nmap")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--path", required=True)
@click.option("--db", default="scanner.db")
def recon_import_nmap(program_id: int, path: str, db: str) -> None:
    """Import nmap-compatible XML or grepable output."""
    from .engine_ecosystem.recon_pipeline import import_nmap
    database = Database(db)
    out = import_nmap(database, program_id, path)
    console.print(f"[green]Nmap import complete: {out}[/green]")
    database.close()


@recon.command("subdomains")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--target", required=True,
              help="Domain to enumerate subdomains for.")
@click.option("--db", default="scanner.db")
@click.option("--config", default="scanner/config.yaml")
@click.option("--mode", type=click.Choice(["passive", "active", "full"]),
              default="passive")
def recon_subdomains(program_id: int, target: str, db: str, config: str,
                     mode: str) -> None:
    """Run Subfinder passive subdomain enumeration for a target."""
    from .engine_ecosystem.contracts import (
        EngineCapability, EngineDescriptor, EngineExecutionContext,
        EngineType,
    )
    from .engine_ecosystem.engines.subfinder_engine import SubfinderEngine

    database = Database(db)
    try:
        descriptor = EngineDescriptor(
            engine_id="subfinder",
            name="Subfinder",
            version="1.0.0",
            engine_type=EngineType.RECON,
            description="ProjectDiscovery Subfinder — passive subdomain enumeration",
            capabilities=frozenset({
                EngineCapability.TARGET_SCOPING,
                EngineCapability.PASSIVE_SCAN,
                EngineCapability.RESULT_NORMALIZATION,
                EngineCapability.BATCH_RESULTS,
            }),
        )
        engine = SubfinderEngine(descriptor, db=database, program_id=program_id)

        installed = asyncio.run(engine.install_check())
        if not installed:
            console.print("[yellow]Subfinder binary not found.[/yellow]")
            console.print("Install it: enumerator engine install subfinder")
            raise SystemExit(1)

        health = asyncio.run(engine.health_check())
        console.print(f"Subfinder health: {health.status.value} — {health.message}")

        context = EngineExecutionContext(
            execution_id=f"recon-subdomains-{program_id}",
            program_id=program_id,
            targets=[target],
            mode=mode,
        )
        result = asyncio.run(engine.execute(context))

        console.print(f"[green]Subfinder scan complete: {result.status}[/green]")
        console.print(f"  targets_scanned: {result.targets_scanned}")
        found = 0
        if result.metrics:
            found = result.metrics.get("subdomains_found", 0)
        console.print(f"  subdomains_found: {found}")
        if result.raw_results:
            for item in result.raw_results:
                console.print(
                    f"  - {item.get('target')} "
                    f"(source={item.get('subdomain_source')})"
                )
        if result.errors:
            for err in result.errors:
                console.print(f"[red]error: {err}[/red]")
    finally:
        database.close()


@click.group()
def asset() -> None:
    """Asset intelligence and attack-surface graph."""


@asset.command("add")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--value", required=True)
@click.option("--type", "type_", default="subdomain",
              type=click.Choice(["domain", "subdomain", "ip", "api", "storage",
                                 "website", "server", "cloud", "mobile",
                                 "dev"]))
@click.option("--owner", default="")
@click.option("--criticality", type=int, default=0)
@click.option("--db", default="scanner.db")
def asset_add(program_id: int, value: str, type_: str, owner: str,
              criticality: int, db: str) -> None:
    """Create or update a program asset."""
    database = Database(db)
    asset_id = database.upsert_target(program_id, value, type_, owner,
                                      criticality)
    console.print(f"[green]asset {asset_id}: {value}[/green]")
    database.close()


@asset.command("expand-wildcards")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--limit", type=int, default=200)
@click.option("--db", default="scanner.db")
def asset_expand_wildcards(program_id: int, limit: int, db: str) -> None:
    """Resolve wildcard targets (*.example.com) into concrete subdomains."""
    database = Database(db)
    out = database.expand_wildcard_targets(program_id, limit=limit)
    console.print(
        f"[green]expanded {out['count']} wildcard subdomain(s) for program "
        f"{out['program_id']}[/green]")
    for name in out["expanded"]:
        console.print(f"  + {name}")
    database.close()


@asset.command("list")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--type", "type_", default=None)
@click.option("--status", default=None)
@click.option("--tag", default=None)
@click.option("--min-criticality", type=int, default=None)
@click.option("--db", default="scanner.db")
def asset_list(program_id: int, type_: str | None, status: str | None,
               tag: str | None, min_criticality: int | None,
               db: str) -> None:
    """List enriched assets."""
    database = Database(db)
    for row in database.list_targets(program_id, type_, status=status,
                                     tag=tag,
                                     min_criticality=min_criticality):
        console.print(f"{row['id']:<6} {row['type']:<10} "
                      f"crit={row['criticality']:<3} {row['value']}")
    database.close()


@asset.command("show")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--value", required=True)
@click.option("--db", default="scanner.db")
def asset_show(program_id: int, value: str, db: str) -> None:
    """Show one asset with tags, relations, and history."""
    database = Database(db)
    row = database.get_target(program_id, value)
    if row is None:
        console.print("[yellow]asset not found[/yellow]")
        return
    console.print(row)
    console.print("tags", database.list_asset_tags(program_id, value))
    console.print("relations", database.list_relations(
        program_id, asset_value=value))
    console.print("history", database.list_asset_history(program_id, value))
    database.close()


@asset.command("tag")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--value", required=True)
@click.option("--tag", required=True)
@click.option("--source", default="manual")
@click.option("--db", default="scanner.db")
def asset_tag(program_id: int, value: str, tag: str, source: str,
              db: str) -> None:
    """Add a tag to an asset."""
    database = Database(db)
    tid = database.add_asset_tag(program_id, value, tag, source)
    console.print(f"[green]tagged asset tag_id={tid}[/green]")
    database.close()


@asset.command("criticality")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--value", required=True)
@click.option("--score", type=int, required=True)
@click.option("--owner", default=None)
@click.option("--status", default=None)
@click.option("--db", default="scanner.db")
def asset_criticality(program_id: int, value: str, score: int,
                      owner: str | None, status: str | None,
                      db: str) -> None:
    """Set asset criticality, owner, or status."""
    database = Database(db)
    database.update_target(program_id, value, owner=owner,
                           criticality=score, status=status)
    console.print(f"[green]updated {value}[/green]")
    database.close()


@asset.command("relations")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--value", default=None)
@click.option("--db", default="scanner.db")
def asset_relations(program_id: int, value: str | None, db: str) -> None:
    """List asset relationships."""
    database = Database(db)
    for row in database.list_relations(program_id, asset_value=value):
        console.print(f"{row['src_value']} -> {row['relation']} -> "
                      f"{row['dst_value']} ({row['confidence']})")
    database.close()


@asset.command("history")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--value", default=None)
@click.option("--db", default="scanner.db")
def asset_history(program_id: int, value: str | None, db: str) -> None:
    """List asset history."""
    database = Database(db)
    for row in database.list_asset_history(program_id, value):
        console.print(f"{row['created_at']} {row['asset_value']} "
                      f"{row['event']} {row['payload']}")
    database.close()


@asset.command("enrich")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--root", required=True)
@click.option("--db", default="scanner.db")
def asset_enrich(program_id: int, root: str, db: str) -> None:
    """Run passive enrichment for a program root."""
    from .platform.recon.asset_intel import AssetIntelligenceEngine
    database = Database(db)
    engine = AssetIntelligenceEngine.for_program(database, program_id)
    result = asyncio.run(engine.enrich(root))
    console.print(result)
    database.close()


@asset.command("evidence")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--value", required=True)
@click.option("--out-dir", required=True)
@click.option("--db", default="scanner.db")
def asset_evidence(program_id: int, value: str, out_dir: str,
                   db: str) -> None:
    """Write asset snapshot, certificate PEM, DNS diff, and graph exports."""
    from .platform.recon.asset_intel import AssetIntelligenceEngine
    database = Database(db)
    engine = AssetIntelligenceEngine.for_program(database, program_id)
    console.print(engine.evidence(value, out_dir))
    database.close()


@asset.command("export")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--format", "fmt", type=click.Choice(["json", "csv"]),
              default="json")
@click.option("--output", default=None)
@click.option("--db", default="scanner.db")
def asset_export(program_id: int, fmt: str, output: str | None,
                 db: str) -> None:
    """Export the asset graph as JSON or CSV."""
    from .platform.recon.asset_intel import AssetIntelligenceEngine
    database = Database(db)
    engine = AssetIntelligenceEngine.for_program(database, program_id)
    data = engine.export_graph(fmt)
    if output:
        open(output, "w", encoding="utf-8").write(data)
        console.print(f"[green]exported {output}[/green]")
    else:
        console.print(data)
    database.close()


@asset.command("permute")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--root", required=True, help="Root domain (e.g., example.com)")
@click.option("--tech", "techniques", multiple=True,
              type=click.Choice(["altdns", "dnsgen", "reciprocal", "tld"]),
              default=["altdns", "dnsgen"],
              help="Permutation techniques to use")
@click.option("--wordlist", default=None, help="Custom wordlist file")
@click.option("--max-perms", type=int, default=50000, help="Maximum permutations to generate")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def asset_permute(program_id: int, root: str, techniques: tuple[str, ...],
                  wordlist: str | None, max_perms: int, config: str, db: str) -> None:
    """Generate subdomain permutations using dnsgen/altdns techniques."""
    from .discovery.permutations import PermutationConfig, run_permutations
    database = Database(db)
    load_config(config).model_dump()

    perm_config = PermutationConfig(
        enable_dnsgen="dnsgen" in techniques,
        enable_altdns="altdns" in techniques,
        wordlist_path=wordlist,
        max_permutations=max_perms
    )

    result = asyncio.run(run_permutations(
        database, program_id, root, perm_config, list(techniques)
    ))

    console.print(
        f"[green]Permutation complete for program {result['program_id']}[/green]"
    )
    console.print(f"  Root domain: {result['root_domain']}")
    console.print(f"  Seed subdomains: {result['seeds']}")
    console.print(f"  Generated permutations: {result['generated']}")
    console.print(f"  New subdomains added: {result['new_subdomains']}")

    if result["new_subdomains"] > 0:
        console.print("\n[cyan]New subdomains:[/cyan]")
        for perm in result["permutations"][:50]:
            console.print(f"  + {perm}")
        if len(result["permutations"]) > 50:
            console.print(f"  ... and {len(result['permutations']) - 50} more")

    database.close()


@click.group()
def intelligence() -> None:
    """Attack surface intelligence layer."""


@intelligence.command("ingest")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--results", "results_path", required=True,
              help="JSON file containing a list of scan results")
@click.option("--source", default="scan")
@click.option("--db", default="scanner.db")
def intelligence_ingest(program_id: int, results_path: str, source: str,
                        db: str) -> None:
    import json

    from .platform.intel.intelligence import IntelStore
    database = Database(db)
    data = json.loads(Path(results_path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("results", [])
    store = IntelStore.for_program(database, program_id)
    out = store.ingest_scan(data[0].get("root", "") if data else "", data, source)
    console.print(f"[green]Intelligence ingested: {out}[/green]")
    database.close()


@intelligence.command("collect")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--target", required=True)
@click.option("--no-http", is_flag=True, help="Skip HTTP technology probe.")
@click.option("--queue/--no-queue", "use_queue", default=True,
              help="Use the durable DB queue and async worker path.")
@click.option("--external", is_flag=True,
              help="Opt in to configured external intelligence sources.")
@click.option("--source", "sources", multiple=True,
              help="External source name; repeatable.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def intelligence_collect(program_id: int, target: str, no_http: bool,
                         use_queue: bool, external: bool,
                         sources: tuple[str, ...], config: str, db: str) -> None:
    from .platform.intel.intelligence import IntelStore
    database = Database(db)
    cfg = load_config(config).model_dump()
    store = IntelStore.for_program(database, program_id, cfg)
    if use_queue:
        out = asyncio.run(store.collect_target_queued(target,
            do_http=not no_http, external=external,
            sources=list(sources) or None))
    else:
        out = asyncio.run(store.collect_target(target,
            do_http=not no_http, external=external,
            sources=list(sources) or None))
    console.print(f"[green]Collected: {out}[/green]")
    database.close()


@intelligence.command("run")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--target", required=True)
@click.option("--no-http", is_flag=True, help="Skip HTTP technology probe.")
@click.option("--queue/--no-queue", "use_queue", default=True,
              help="Use the durable DB queue and async worker path.")
@click.option("--external", is_flag=True,
              help="Opt in to configured external intelligence sources.")
@click.option("--source", "sources", multiple=True,
              help="External source name; repeatable.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def intelligence_run(program_id: int, target: str, no_http: bool,
                     use_queue: bool, external: bool,
                     sources: tuple[str, ...], config: str, db: str) -> None:
    """Spec-compatible alias for ``intelligence collect``."""
    from .platform.intel.intelligence import IntelStore
    database = Database(db)
    cfg = load_config(config).model_dump()
    store = IntelStore.for_program(database, program_id, cfg)
    if use_queue:
        out = asyncio.run(store.collect_target_queued(target,
            do_http=not no_http, external=external,
            sources=list(sources) or None))
    else:
        out = asyncio.run(store.collect_target(target,
            do_http=not no_http, external=external,
            sources=list(sources) or None))
    console.print(f"[green]Collected: {out}[/green]")
    database.close()


@intelligence.command("show")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--db", default="scanner.db")
def intelligence_show(program_id: int, asset: str | None, db: str) -> None:
    database = Database(db)
    rows = database.list_intel(program_id, asset_value=asset)
    for r in rows[:50]:
        console.print(f"{r['kind']:<12} {r['source']:<12} {r['asset_value']} "
                      f"conf={r['confidence']}")
    database.close()


@intelligence.command("score")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", required=True)
@click.option("--db", default="scanner.db")
def intelligence_score(program_id: int, asset: str, db: str) -> None:
    from .platform.intel.intelligence import IntelStore
    database = Database(db)
    out = IntelStore.for_program(database, program_id).score(asset)
    console.print(out)
    database.close()


@intelligence.command("graph")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--out", required=True)
@click.option("--db", default="scanner.db")
def intelligence_graph(program_id: int, out: str, db: str) -> None:
    from .platform.intel.intelligence import IntelStore
    database = Database(db)
    graph = IntelStore.for_program(database, program_id).graph()
    Path(out).write_text(json.dumps(graph, indent=2), encoding="utf-8")
    console.print(f"[green]Graph written to {out}[/green]")
    database.close()


@intelligence.command("changes")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--since", default=None)
@click.option("--db", default="scanner.db")
def intelligence_changes(program_id: int, since: str | None, db: str) -> None:
    from .platform.intel.intelligence import IntelStore
    database = Database(db)
    for c in IntelStore.for_program(database, program_id).changes(since):
        console.print(f"{c['created_at']} {c['asset_value']} {c['event']}")
    database.close()


@intelligence.command("report")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--out", required=True)
@click.option("--format", "fmt", type=click.Choice(["json", "md", "html", "pdf"]),
              default="json")
@click.option("--db", default="scanner.db")
def intelligence_report(program_id: int, out: str, fmt: str, db: str) -> None:
    from .platform.intel.intelligence import IntelStore, save_report
    database = Database(db)
    report = IntelStore.for_program(database, program_id).report()
    path = save_report(report, out, fmt)
    console.print(f"[green]Intelligence report written to {path}[/green]")
    database.close()


@intelligence.command("picture")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--db", default="scanner.db")
def intelligence_picture(program_id: int, asset: str | None, db: str) -> None:
    """Print the complete, source-attributed attack-surface picture (spec 22)."""
    from .platform.recon.attack_surface import AttackSurfaceEngine
    database = Database(db)
    picture = AttackSurfaceEngine.for_program(database, program_id).picture(
        program_id, asset)
    console.print(json.dumps(picture, indent=2, default=str))
    database.close()


@intelligence.command("passive-dns")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--root", required=True, help="Root domain (e.g., example.com)")
@click.option("--source", "sources", multiple=True,
              type=click.Choice(["securitytrails", "censys", "farsight", "virustotal",
                                 "passivetotal", "crt_sh", "threatcrowd", "dnsdumpster"]),
              help="Passive DNS source to query; repeatable. Defaults to all enabled.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def intelligence_passive_dns(program_id: int, root: str, sources: tuple[str, ...],
                              config: str, db: str) -> None:
    """Collect passive DNS data from commercial and public APIs."""

    from .platform.recon.passive_dns import PassiveDNSConfig, run_passive_dns
    database = Database(db)
    cfg = load_config(config).model_dump()

    # Extract API keys from config
    passive_config = PassiveDNSConfig(
        securitytrails_key=cfg.get("securitytrails_key"),
        censys_id=cfg.get("censys_id"),
        censys_secret=cfg.get("censys_secret"),
        farsight_key=cfg.get("farsight_key"),
        dnsdb_key=cfg.get("dnsdb_key"),
        virustotal_key=cfg.get("virustotal_key"),
        passivetotal_key=cfg.get("passivetotal_key"),
        passivetotal_user=cfg.get("passivetotal_user"),
        enabled_sources=cfg.get("passive_dns_enabled_sources"),
        disabled_sources=cfg.get("passive_dns_disabled_sources"),
        rate_limit=cfg.get("passive_dns_rate_limit", 10.0),
        timeout=cfg.get("passive_dns_timeout", 30.0),
    )

    result = asyncio.run(run_passive_dns(
        database, program_id, root, passive_config, list(sources) or None
    ))

    console.print(f"[green]Passive DNS collected for {result['root']}[/green]")
    console.print(f"  Total subdomains: {result['total']}")
    console.print(f"  Sources queried: {len(result['sources'])}")
    for src in result["sources"]:
        console.print(f"    {src['kind']:<15} {src.get('count', 0):>5} subdomains  (id: {src.get('source_id', 'error')})")

    if result.get("names"):
        console.print("\n[cyan]Subdomains found:[/cyan]")
        for name in result["names"][:50]:
            console.print(f"  {name}")
        if len(result["names"]) > 50:
            console.print(f"  ... and {len(result['names']) - 50} more")

    database.close()


@intelligence.command("ssl-history")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--root", required=True, help="Root domain (e.g., example.com)")
@click.option("--source", "sources", multiple=True,
              help="CT log URL to query; repeatable. Defaults to all known logs.")
@click.option("--max-certs", type=int, default=10000, help="Maximum certificates per log")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def intelligence_ssl_history(program_id: int, root: str, sources: tuple[str, ...],
                              max_certs: int, config: str, db: str) -> None:
    """Collect historical SSL certificates from Certificate Transparency logs."""
    from .platform.recon.ssl_history import SSLHistoryConfig, run_ssl_history
    database = Database(db)
    cfg = load_config(config).model_dump()

    ssl_config = SSLHistoryConfig(
        ct_logs=cfg.get("ssl_ct_logs"),
        enabled_sources=cfg.get("ssl_enabled_sources"),
        disabled_sources=cfg.get("ssl_disabled_sources"),
        timeout=cfg.get("ssl_timeout", 30.0),
        max_certificates=max_certs,
        verify_merkle=cfg.get("ssl_verify_merkle", True),
        include_expired=cfg.get("ssl_include_expired", True),
        include_precursors=cfg.get("ssl_include_precursors", True),
        rate_limit=cfg.get("ssl_rate_limit", 20.0),
    )

    result = asyncio.run(run_ssl_history(
        database, program_id, root, ssl_config, list(sources) or None
    ))

    console.print(f"[green]SSL History collected for {result['root']}[/green]")
    console.print(f"  Total certificates: {result['total_certificates']}")
    console.print(f"  Total subdomains: {result['total_subdomains']}")
    console.print(f"  Logs queried: {len(result['logs'])}")
    for log in result["logs"]:
        console.print(f"    {log.get('log', log.get('source', 'unknown')):<50} "
                      f"certs: {log.get('certificates', 0):>5} "
                      f"subs: {log.get('subdomains', 0):>5}")
        if log.get("errors"):
            for err in log["errors"][:3]:
                console.print(f"      [red]Error:[/red] {err}")

    if result.get("errors"):
        console.print(f"\n[red]Total errors: {len(result['errors'])}[/red]")

    database.close()


@intelligence.command("cloud-assets")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--root", required=True, help="Root domain/organization name (e.g., example.com)")
@click.option("--provider", "providers", multiple=True,
              type=click.Choice(["aws", "gcp", "azure"]),
              help="Cloud provider to enumerate; repeatable. Defaults to all enabled.")
@click.option("--max-buckets", type=int, default=5000, help="Maximum buckets to check per provider")
@click.option("--check-perms/--no-check-perms", default=True, help="Check bucket permissions")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def intelligence_cloud_assets(program_id: int, root: str, providers: tuple[str, ...],
                               max_buckets: int, check_perms: bool, config: str, db: str) -> None:
    """Enumerate cloud storage assets (S3, GCS, Azure Blob)."""
    from .platform.recon.cloud_assets import CloudAssetConfig, run_cloud_enum
    database = Database(db)
    cfg = load_config(config).model_dump()

    cloud_config = CloudAssetConfig(
        aws_access_key=cfg.get("aws_access_key"),
        aws_secret_key=cfg.get("aws_secret_key"),
        aws_region=cfg.get("aws_region", "us-east-1"),
        gcp_project=cfg.get("gcp_project"),
        gcp_credentials=cfg.get("gcp_credentials"),
        azure_subscription_id=cfg.get("azure_subscription_id"),
        azure_tenant_id=cfg.get("azure_tenant_id"),
        azure_client_id=cfg.get("azure_client_id"),
        azure_client_secret=cfg.get("azure_client_secret"),
        enabled_providers=cfg.get("cloud_enabled_providers"),
        disabled_providers=cfg.get("cloud_disabled_providers"),
        timeout=cfg.get("cloud_timeout", 30.0),
        rate_limit=cfg.get("cloud_rate_limit", 10.0),
        max_buckets=max_buckets,
        check_permissions=check_perms,
        wordlist_path=cfg.get("cloud_wordlist"),
    )

    result = asyncio.run(run_cloud_enum(
        database, program_id, root, cloud_config, list(providers) or None
    ))

    console.print(f"[green]Cloud assets enumerated for {result['root']}[/green]")
    console.print(f"  Total assets: {result['total_assets']}")
    console.print(f"  Public assets: {result['public_assets']}")
    for provider, data in result["providers"].items():
        if "error" in data:
            console.print(f"  [red]{provider}:[/red] {data['error']}")
        else:
            console.print(f"  {provider}: {data['assets_found']} assets ({data['public_assets']} public)")
            for atype, count in data.get("asset_types", {}).items():
                console.print(f"    {atype}: {count}")

    if result.get("assets"):
        console.print("\n[cyan]Discovered assets:[/cyan]")
        for asset in result["assets"][:50]:
            pub = "[green]PUBLIC[/green]" if asset["public"] else "[dim]private[/dim]"
            console.print(f"  {asset['provider']}/{asset['type']}: {asset['name']} {pub}")
        if len(result["assets"]) > 50:
            console.print(f"  ... and {len(result['assets']) - 50} more")

    database.close()


@intelligence.command("dns")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--target", required=True)
@click.option("--out", default=None, help="Optional JSON output path.")
@click.option("--db", default="scanner.db")
def intelligence_dns(program_id: int, target: str, out: str | None, db: str) -> None:
    """Collect DNS records with multi-resolver cache and history."""
    import json as _json

    from .platform.recon.dns_intel import DNSEngine
    database = Database(db)
    engine = DNSEngine(database, program_id)
    result = asyncio.run(engine.collect(target))
    if out:
        Path(out).write_text(_json.dumps(result, indent=2), encoding="utf-8")
    console.print(f"[green]DNS collected: {result}[/green]")
    database.close()


@intelligence.command("whois")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--target", required=True)
@click.option("--out", default=None, help="Optional JSON output path.")
@click.option("--db", default="scanner.db")
def intelligence_whois(program_id: int, target: str, out: str | None,
                       db: str) -> None:
    """Collect domain registration facts from RDAP."""
    import json as _json

    from .platform.recon.domain_intel import DomainIntelEngine
    database = Database(db)
    engine = DomainIntelEngine.for_program(database, program_id)
    result = asyncio.run(engine.collect(target))
    if out:
        Path(out).write_text(_json.dumps(result, indent=2), encoding="utf-8")
    console.print(f"[green]WHOIS collected: {result}[/green]")
    database.close()


@intelligence.command("targets")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--type", "type_", default=None)
@click.option("--db", default="scanner.db")
def intelligence_targets(program_id: int, type_: str | None, db: str) -> None:
    """List normalized targets and criticality."""
    database = Database(db)
    for t in database.list_targets(program_id, type_):
        console.print(f"{t['criticality']:>3} {t['type']:<10} {t['value']}")
    database.close()


@intelligence.command("applications")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def intelligence_applications(program_id: int, db: str) -> None:
    """List the dedicated application inventory."""
    database = Database(db)
    for app in database.list_applications(program_id):
        console.print(f"{app['name']:<24} {app['version']:<12} "
                      f"{app['category']:<14} {app['asset_value']}")
    database.close()


@intelligence.command("cert")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", required=True)
@click.option("--discover", is_flag=True, help="List SAN names for discovery.")
@click.option("--db", default="scanner.db")
def intelligence_cert(program_id: int, asset: str, discover: bool, db: str) -> None:
    """Show certificate expiry status or SAN-derived candidates."""
    from .platform.intel.intelligence import IntelStore
    database = Database(db)
    store = IntelStore.for_program(database, program_id)
    if discover:
        for name in store.discover_from_cert(asset):
            console.print(name)
    else:
        console.print(store.cert_status(asset))
    database.close()


@intelligence.command("infra")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def intelligence_infra(program_id: int, db: str) -> None:
    """List observed IP infrastructure."""
    database = Database(db)
    for row in database.list_ip():
        console.print(f"{row['ip']:<16} cloud={row['cloud'] or '-'} "
                      f"cdn={row['cdn'] or '-'} org={row['org'] or '-'}")
    database.close()


@intelligence.command("crawl")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--seed", required=True)
@click.option("--max-pages", default=100, type=int)
@click.option("--db", default="scanner.db")
def intelligence_crawl(program_id: int, seed: str, max_pages: int, db: str) -> None:
    """Crawl a program-scoped web surface and store URLs/JS/API facts."""
    from .platform.intel.intelligence import IntelStore
    from .platform.recon.web_intel import WebCrawler
    database = Database(db)
    crawler = WebCrawler(database, program_id,
                         IntelStore.for_program(database, program_id).scope,
                         max_pages=max_pages)
    result = asyncio.run(crawler.crawl(seed))
    console.print(f"[green]Crawl complete: pages={result.pages} "
                  f"endpoints={result.endpoints} js={result.js_files}[/green]")
    database.close()


@intelligence.command("apis")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--openapi", default=None, help="Optional OpenAPI JSON file to import.")
@click.option("--db", default="scanner.db")
def intelligence_apis(program_id: int, openapi: str | None, db: str) -> None:
    """Discover API endpoints from crawled URLs/JS or import OpenAPI."""
    import json as _json

    from .platform.recon.web_intel import APIDiscovery
    database = Database(db)
    api = APIDiscovery(database, program_id)
    out = api.discover()
    if openapi:
        out["openapi_paths"] = api.import_openapi(
            _json.loads(Path(openapi).read_text(encoding="utf-8")))
    console.print(f"[green]API discovery: {out}[/green]")
    database.close()


@intelligence.command("neighbors")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", required=True)
@click.option("--db", default="scanner.db")
def intelligence_neighbors(program_id: int, asset: str, db: str) -> None:
    """Show first-degree graph neighbors for an asset."""
    from .platform.intel.intelligence import IntelStore
    database = Database(db)
    graph = IntelStore.for_program(database, program_id).neighbors(asset)
    console.print(f"[cyan]nodes={len(graph['nodes'])} edges={len(graph['edges'])}[/cyan]")
    database.close()


@intelligence.command("diff")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def intelligence_diff(program_id: int, db: str) -> None:
    """Show asset lifecycle changes."""
    from .platform.intel.intelligence import IntelStore
    database = Database(db)
    out = IntelStore.for_program(database, program_id).diff_assets()
    console.print(f"[green]targets={out['targets']} changes={len(out['changes'])}[/green]")
    database.close()


@intelligence.command("export")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--out", required=True, help="Output file path")
@click.option("--format", type=click.Choice(["json", "graphml"]), default="json")
@click.option("--db", default="scanner.db")
def intelligence_export(program_id: int, out: str, format: str, db: str) -> None:
    """Export intelligence bundle in JSON or GraphML format."""
    from .platform.intel.intelligence_engine import IntelligenceEngine
    database = Database(db)
    engine = IntelligenceEngine(db=database, program_id=program_id)
    
    if format == "graphml":
        result = engine.graph.export("graphml")
        with open(out, "w") as f:
            f.write(result["graphml"])
    else:
        result = engine.export_bundle()
        with open(out, "w") as f:
            json.dump(result, f, indent=2, default=str)
    
    console.print(f"[green]Intelligence bundle exported to {out}[/green]")
    database.close()


@intelligence.command("import")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--file", "import_file", required=True, help="Import file path")
@click.option("--db", default="scanner.db")
def intelligence_import(program_id: int, import_file: str, db: str) -> None:
    """Import intelligence bundle from JSON file."""
    from .platform.intel.intelligence_engine import IntelligenceEngine
    database = Database(db)
    engine = IntelligenceEngine(db=database, program_id=program_id)
    
    with open(import_file) as f:
        bundle = json.load(f)
    
    result = engine.import_bundle(bundle)
    console.print(f"[green]Imported: {result}[/green]")
    database.close()


@click.command()
@click.option("--db", default="scanner.db")
@click.option("--config", default="scanner/config.yaml")
@click.option("--host", default="127.0.0.1")
@click.option("--port", default=8090, type=int)
@click.option("--dist", default="gui/dist", help="GUI dist directory")
def gui(db: str, config: str, host: str, port: int, dist: str) -> None:
    """Serve the Takeover Scanner GUI (FastAPI + React)."""
    from .gui_server import serve_gui
    console.print(f"[green]GUI on http://{host}:{port}[/green]")
    console.print(f"[dim]API docs at http://{host}:{port}/api/docs[/dim]")
    console.print(f"[dim]WebSocket at ws://{host}:{port}/ws[/dim]")
    import asyncio
    asyncio.run(serve_gui(
        host=host,
        port=port,
        db_path=db,
        config_path=config,
        dist_dir=dist,
    ))


@click.command()
@click.argument("target", required=False)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--modules", default="recon,takeover,report",
              help="Comma-separated workflow modules.")
@click.option("--output", default=None)
@click.option("--authorize", is_flag=True)
@click.option("--force", is_flag=True)
def assess(target: str | None, config: str, db: str, program_id: int | None,
           modules: str, output: str | None, authorize: bool, force: bool) -> None:
    """Run a guided assessment (prompts for a target when omitted)."""
    from .workflow.engine import run_modules
    if not target:
        target = click.prompt("Target root domain")
    target = target.strip().lower().rstrip(".")
    try:
        cfg = load_config(config)
    except ValueError as exc:
        console.print(f"[bold red]CONFIG ERROR:[/bold red]\n{exc}")
        raise SystemExit(1)
    data = cfg.model_dump()
    data["settings"] = apply_speed(data["settings"], data["settings"].get("speed", "normal"))
    data.setdefault("recon_mode", "passive")
    database = Database(db)
    pid = program_id or database.create_program(target)
    try:
        enforce(target, data, "scan", authorized_flag=authorize)
        database.upsert_target(pid, target, "domain")
        audit = AuditLog(cfg.settings.audit_log)
        scope = Scope.from_config(data)
        fpdb = FingerprintDB.from_config(data)
        out = output or str(Path(cfg.settings.report_dir) / "assessments" /
                            datetime.now(UTC).strftime("%Y%m%d_%H%M%S"))
        selected = [m.strip() for m in modules.split(",") if m.strip()]
        results = run_modules(database, pid, target, selected, data, scope, audit,
                              Metrics(), fpdb, output_dir=out, force=force)
        for row in results:
            console.print(f"[bold]{row['module']}[/bold]: {row['status']} "
                          f"{row.get('error') or ''}")
        console.print(f"[dim]Assessment output: {out}[/dim]")
    except (AuthorizationError, ScopeError) as exc:
        console.print(f"[bold red]AUTHORIZATION/SCOPE ERROR:[/bold red] {exc}")
        raise SystemExit(1)
    finally:
        database.close()


@click.group()
@click.version_option(VERSION, "--version", "-V", prog_name="enumerator")
def cli() -> None:
    """Enumerator — subdomain takeover scanner enterprise CLI."""
    ctx = click.get_current_context(silent=True)
    invoked = ctx.invoked_subcommand if ctx is not None else None
    if invoked not in (None, "check-update", "update", "version", "rollback"):
        maybe_notify_update()


@click.command()
@click.option("--db", default=None, help="Database path or server URL.")
@click.option("--host", default=None, help="Bind address (default 127.0.0.1).")
@click.option("--port", default=None, type=int, help="Bind port (default 8088).")
@click.option("--audit-log", default=None, help="Audit JSONL path.")
def serve(db: str | None, host: str | None, port: int | None,
          audit_log: str | None) -> None:
    """Serve the REST API (FastAPI/uvicorn)."""
    from .platform.api.api import create_app
    from .platform.api.api import serve as serve_api
    from .platform.auth.auth import Auth
    db = db or str(default_db_path())
    host = host or os.environ.get("SCANNER_HOST", "127.0.0.1")
    port = int(port or os.environ.get("SCANNER_PORT", "8088"))
    audit_log = audit_log or os.environ.get(
        "SCANNER_AUDIT_LOG",
        str(user_log_dir() / "audit.jsonl") if is_frozen() else "reports/audit.jsonl")
    rate_limit = int(os.environ.get("SCANNER_API_RATE_LIMIT", "120"))
    database = Database(db)
    app = create_app(database, Auth(database), AuditLog(audit_log),
                     rate_limit=rate_limit)
    console.print(f"[green]API on http://{host}:{port} (docs at /docs)[/green]")
    serve_api(app, host=host, port=port)


@click.command()
@click.option("--db", default=None)
@click.option("--config", default=None)
@click.option("--worker-id", default=None)
@click.option("--max-jobs", default=1000, type=int)
def worker(db: str | None, config: str | None, worker_id: str | None,
           max_jobs: int) -> None:
    """Run a distributed worker that drains the queued scan jobs."""
    from .platform.infra.worker import Worker
    db = db or str(default_db_path())
    config = config or str(default_config_path())
    cfg = load_config(config)
    cfg_dict = cfg.model_dump()
    audit = AuditLog(cfg.settings.audit_log)
    report = Report(cfg.settings.report_dir)
    scope = Scope.from_config(cfg_dict)
    fpdb = FingerprintDB.from_config(cfg_dict)
    metrics = Metrics()
    database = Database(db)
    if cfg.settings.enable_wal:
        database.enable_sqlite_pragmas()

    async def runner(root: str):
        return await scan_root(root, cfg_dict, scope, fpdb, audit, report,
                               metrics, cfg.settings.resume, None)

    w = Worker(database, runner, worker_id=worker_id)
    processed = w.run_until_empty(max_jobs=max_jobs)
    console.print(f"[green]Worker processed {processed} job(s).[/green]")
    database.close()


@click.command()
@click.option("--db", default=None, help="Database path or server URL.")
@click.option("--config", default=None, help="Config path.")
def health(db: str | None, config: str | None) -> None:
    """Show local resource, database and schema health (no network)."""
    from .core.resources import ResourceMonitor
    db = db or str(default_db_path())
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
        main, target=target, config=config, passive=passive, dns_deep=False,
        output=output, speed=profile, proxy=None, no_resume=False, metrics_port=None,
        monitor=False, notify=False, custom_fingerprints=None, db=db,
        dashboard=None, serve=None)


@click.command()
@click.option("--config", default="scanner/config.yaml",
              help="Config path (used when --engagement is omitted).")
@click.option("--engagement", default=None,
              help="Engagement slug; loads scanner/configs/<slug>.yaml.")
def repl(config: str, engagement: str | None) -> None:
    """Typed-command terminal console (REPL): type recon/takeover/crawl/... """
    from .cli.repl import run_repl
    cfg = f"scanner/configs/{engagement}.yaml" if engagement else config
    run_repl(cfg)


@click.command()
@click.option("--config", default="scanner/config.yaml",
              help="Config path (used when --engagement is omitted).")
@click.option("--engagement", default=None,
              help="Engagement slug; loads scanner/configs/<slug>.yaml.")
def shell(config: str, engagement: str | None) -> None:
    """Launch the unified console: every CLI command runs inside it."""
    from .cli.repl import run_repl
    cfg = f"scanner/configs/{engagement}.yaml" if engagement else config
    run_repl(cfg)


@click.command("console")
@click.option("--config", default=None, help="Config path (default: resolved default).")
@click.option("--db", default=None, help="Database path (default: resolved default).")
@click.option("--program", "program_id", type=int, default=None,
              help="Active program context for the session.")
@click.option("--user-id", type=int, default=None,
              help="Active user context for the session.")
def console_cmd(config: str | None, db: str | None, program_id: int | None,
                user_id: int | None) -> None:
    """Persistent interactive console: one session, config + DB + history."""
    from .cli.console import run_console

    run_console(config, db, program_id=program_id, user_id=user_id)


@click.command()
@click.argument("section", nargs=-1)
def reference(section: tuple[str, ...]) -> None:
    """Show the built-in command reference (nothing is executed).

    SECTION is a group path, e.g. 'db' or 'program scope'. Omit to list groups.
    """
    from .cli.reference import render
    click.echo(render(section))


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

    from .core.db import Database
    from .platform.infra.tasks import TaskQueue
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
    from .core.db import Database
    from .platform.execution.bootstrap import register_aek_task_handlers
    from .platform.infra.tasks import TaskQueue, TaskWorker
    database = Database(db)
    q = TaskQueue(database)
    w = TaskWorker(q, name)
    register_aek_task_handlers(w, database)
    try:
        from .platform.infra.findings_bridge import create_findings_bridge

        bridge = create_findings_bridge(database, task_queue=q,
                                        queue_name=queue)
        bridge.register_task_handlers(worker=w)
    except Exception:
        pass
    processed = w.run_forever(queue, max_idle=max_idle)
    click.echo(f"processed {processed} task(s)")
    database.close()


@tasks.command("stats")
@click.option("--db", default="scanner.db")
def tasks_stats(db: str) -> None:
    import json

    from .core.db import Database
    from .platform.infra.tasks import TaskQueue
    database = Database(db)
    click.echo(json.dumps(TaskQueue(database).stats(), indent=2))
    database.close()


@tasks.command("schedule-add")
@click.option("--db", default="scanner.db")
@click.option("--name", required=True)
@click.option("--cron", required=True, help="5-field cron: min hour dom mon dow")
@click.option("--task", "task_name", required=True)
def tasks_schedule_add(db: str, name: str, cron: str, task_name: str) -> None:
    from .core.db import Database
    from .platform.infra.tasks import Scheduler, TaskQueue
    database = Database(db)
    sid = Scheduler(TaskQueue(database), database).add(name, cron, task_name)
    click.echo(f"schedule {sid} ({name}) -> {task_name} @ {cron}")
    database.close()


@tasks.command("schedule-list")
@click.option("--db", default="scanner.db")
def tasks_schedule_list(db: str) -> None:
    import json

    from .core.db import Database
    database = Database(db)
    click.echo(json.dumps(database.list_schedules(), indent=2))
    database.close()


@click.group()
def engagement() -> None:
    """Generate a per-client engagement config."""


@engagement.command("init")
@click.option("--root", required=True, help="Authorized root domain.")
@click.option("--program", default="engagement")
@click.option("--out", required=True, help="Config file to write.")
def engagement_init(root: str, program: str, out: str) -> None:
    import yaml
    cfg = {
        "settings": {
            "concurrency": 50, "report_dir": "reports",
            "require_authorization": True, "require_api_key": True,
            "enable_validation": True, "per_scan_dirs": True,
            "rate_limit_global": 20.0, "rate_limit_per_host": 5.0,
            "egress_guard": True,
        },
        "scope": {"allow": [root], "exclude": []},
        "authorization": {"program": program, "roots": [root],
                          "actions": ["scan"], "expires": None,
                          "max_depth": 5},
        "fingerprints": [],
    }
    Path(out).write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    console.print(f"[green]Engagement config written to {out}[/green]")


@click.group()
def fingerprints() -> None:
    """Inspect fingerprint coverage."""


@fingerprints.command("list")
@click.option("--config", default="scanner/config.yaml")
def fingerprints_list(config: str) -> None:
    cfg = load_config(config)
    fpdb = FingerprintDB.from_config(cfg.model_dump())
    for fp in fpdb.fingerprints:
        console.print(f"{fp.service} | {fp.cname_pattern} | {fp.confidence}")
    console.print(f"[green]{len(fpdb.fingerprints)} fingerprint(s)[/green]")


@click.group()
def claim() -> None:
    """Prove actual control of a dangling resource via canary."""


@claim.command("init")
@click.option("--host", required=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--service", default=None)
def claim_init(host: str, config: str, service: str | None) -> None:
    cfg = load_config(config)
    store = ClaimStore(Path(cfg.settings.report_dir) / "claims")
    v = ClaimVerifier(store, resolver=Resolver(cfg.model_dump()))
    c = v.new_claim(host, service)
    console.print(f"[green]Claim created for {host}[/green]")
    console.print_json(json.dumps(v.instructions(c)))


@claim.command("verify")
@click.option("--host", required=True)
@click.option("--token", default=None)
@click.option("--config", default="scanner/config.yaml")
def claim_verify(host: str, token: str | None, config: str) -> None:
    cfg = load_config(config)
    store = ClaimStore(Path(cfg.settings.report_dir) / "claims")
    v = ClaimVerifier(store, resolver=Resolver(cfg.model_dump()))
    c = asyncio.run(v.verify(host, token))
    console.print(f"[bold]{host}[/bold] status={c.status} method={c.method}")


@claim.command("register")
@click.option("--host", required=True)
@click.option("--token", default=None)
@click.option("--config", default="scanner/config.yaml")
def claim_register(host: str, token: str | None, config: str) -> None:
    from .platform.ops.register import register as do_register
    cfg = load_config(config)
    store = ClaimStore(Path(cfg.settings.report_dir) / "claims")
    claim = store.get(host)
    if claim is None:
        v = ClaimVerifier(store)
        claim = v.new_claim(host)
    res = do_register(claim, claim.service)
    console.print(f"[bold]{host}[/bold] provider={res.provider} "
                  f"available={res.available} registered={res.registered} "
                  f"detail={res.detail}")


@claim.command("list")
@click.option("--config", default="scanner/config.yaml")
def claim_list(config: str) -> None:
    cfg = load_config(config)
    store = ClaimStore(Path(cfg.settings.report_dir) / "claims")
    for c in store.all():
        console.print(f"{c.host} {c.status} {c.method or ''}")


@click.group()
def validate() -> None:
    """Validate findings: re-verify reports or promote vuln candidates."""


@validate.command("report")
@click.option("--report", "report_path", required=True, help="Scan JSON report to re-validate.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--repeats", type=int, default=2)
def validate_report(report_path: str, config: str, repeats: int) -> None:
    """Re-verify findings from a JSON report and emit safe PoC bundles."""
    cfg = load_config(config)
    cfg_dict = cfg.model_dump()
    data = json.loads(Path(report_path).read_text(encoding="utf-8"))
    results = data.get("results", [])
    fpdb = FingerprintDB.from_config(cfg_dict)
    audit = AuditLog(cfg.settings.audit_log)
    verifier = Verifier(cfg_dict, fpdb, audit, Metrics())
    out_dir = Path(cfg.settings.report_dir) / "validation"
    validator = Validator(history_dir=out_dir, repeats=repeats, verifier=verifier)
    validations = asyncio.run(validator.run(results))
    for v in validations:
        console.print(f"[bold]{v.subdomain}[/bold] stable={v.stable} "
                      f"repeats={v.repeats} changed={v.content_changed} "
                      f"digest={Validator.digest(v)[:12]}")
    console.print(f"[green]Validated {len(validations)} finding(s); bundles in {out_dir}[/green]")


@validate.command("candidate")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--id", "candidate_id", type=int, required=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def validate_candidate(program_id: int, candidate_id: int, config: str,
                       db: str) -> None:
    """Reproduce a vulnerability candidate and promote it when confirmed."""
    from .platform.vuln.validation import ValidationEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = ValidationEngine.for_program(database, program_id, cfg)
    try:
        out = engine.validate_candidate(candidate_id)
    except (ValueError, ScopeError) as exc:
        console.print(f"[bold red]VALIDATION ERROR:[/bold red] {exc}")
        raise SystemExit(1)
    console.print(json.dumps(out, indent=2, default=str))
    database.close()


@validate.command("run")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--status", default=None)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def validate_run(program_id: int, status: str | None, config: str, db: str) -> None:
    """List validations and their replay runs for a program."""
    from .platform.vuln.validation import ValidationEngine
    database = Database(db)
    cfg = load_config(config).model_dump()
    engine = ValidationEngine.for_program(database, program_id, cfg)
    console.print(json.dumps(engine.validate_run(status=status),
                             indent=2, default=str))
    database.close()


@click.command()
@click.option("--db", default="scanner.db")
@click.option("--host", required=True)
@click.option("--source", default=None, help="crtsh|virustotal|shodan|censys|securitytrails")
@click.option("--refresh", is_flag=True, help="Ignore cached results.")
def intel(db: str, host: str, source: str | None, refresh: bool) -> None:
    """Query external intelligence sources for a host (opt-in)."""
    import json

    from .core.db import Database
    from .platform.intel.intel import Intel
    database = Database(db)
    if refresh:
        database.clear_intel(host, source)
    client = Intel(database)
    out = client.enumerate(host, [source] if source else None)
    click.echo(json.dumps(out, indent=2))
    client.close()
    database.close()


@click.group()
def workflow() -> None:
    """Run individual workflow modules against the shared database."""


def _workflow_run(target: str, config: str, db: str, program_id: int | None,
                  force: bool, check: tuple[str, ...], output: str | None,
                  modules: list[str], authorize: bool) -> None:
    from .workflow import run_modules
    try:
        cfg = load_config(config)
    except ValueError as exc:
        console.print(f"[bold red]CONFIG ERROR:[/bold red]\n{exc}")
        raise SystemExit(1)
    settings = cfg.settings
    if output:
        settings.report_dir = output
    cfg_dict = cfg.model_dump()
    database = Database(db)
    pid = program_id or database.create_program(target)
    from .core.scope import ProgramScope
    scope = ProgramScope.from_rules(database.list_scope_rules(pid))
    fpdb = FingerprintDB.from_config(cfg_dict)
    audit = AuditLog(settings.audit_log)
    metrics = Metrics()
    try:
        enforce(target, cfg_dict, "scan", authorized_flag=authorize)
        results = run_modules(database, pid, target, modules, cfg_dict, scope,
                              audit, metrics, fpdb, output, force,
                              list(check) or None)
    except (AuthorizationError, ScopeError) as exc:
        console.print(f"[bold red]AUTHORIZATION/SCOPE ERROR:[/bold red] {exc}")
        raise SystemExit(1)
    finally:
        database.close()
    for r in results:
        mark = {"completed": "[green]completed[/green]", "skipped": "[yellow]skipped[/yellow]",
                "failed": "[red]failed[/red]", "blocked": "[red]blocked[/red]"}.get(r["status"], r["status"])
        console.print(f"[bold]{r['module']}[/bold]: {mark} {r.get('result') or ''} {r.get('error') or ''}")


@workflow.command("recon")
@click.argument("target")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--force", is_flag=True)
@click.option("--output", default=None)
@click.option("--authorize", is_flag=True)
def workflow_recon(target, config, db, program_id, force, output, authorize):
    _workflow_run(target, config, db, program_id, force, (), output, ["recon"], authorize)


@workflow.command("crawl")
@click.argument("target")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--force", is_flag=True)
@click.option("--output", default=None)
@click.option("--authorize", is_flag=True)
def workflow_crawl(target, config, db, program_id, force, output, authorize):
    _workflow_run(target, config, db, program_id, force, (), output, ["crawl"], authorize)


@workflow.command("intelligence")
@click.argument("target")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--force", is_flag=True)
@click.option("--output", default=None)
@click.option("--authorize", is_flag=True)
def workflow_intelligence(target, config, db, program_id, force, output, authorize):
    _workflow_run(target, config, db, program_id, force, (), output, ["intelligence"], authorize)


@workflow.command("takeover")
@click.argument("target")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--force", is_flag=True)
@click.option("--output", default=None)
@click.option("--authorize", is_flag=True)
def workflow_takeover(target, config, db, program_id, force, output, authorize):
    _workflow_run(target, config, db, program_id, force, (), output, ["takeover"], authorize)


def _security_run(target: str, config: str, db: str, program_id: int | None,
                  force: bool, checks: list[str], authorize: bool) -> None:
    from .security import run_security_checks
    try:
        cfg = load_config(config)
    except ValueError as exc:
        console.print(f"[bold red]CONFIG ERROR:[/bold red]\n{exc}")
        raise SystemExit(1)
    database = Database(db)
    pid = program_id or database.create_program(target)
    try:
        enforce(target, cfg.model_dump(), "scan", authorized_flag=authorize)
        results = run_security_checks(database, pid, target, checks or None,
                                      force=force)
    except (AuthorizationError, ScopeError) as exc:
        console.print(f"[bold red]AUTHORIZATION/SCOPE ERROR:[/bold red] {exc}")
        raise SystemExit(1)
    finally:
        database.close()
    for r in results:
        console.print(f"[bold]{r.get('check')}[/bold] {r.get('asset')}: "
                      f"{r.get('status')} {r.get('details') or r.get('error') or ''}")


@click.group("security")
def security_cli() -> None:
    """Run individual Security Checks V2 modules."""


def _security_command(name: str):
    @click.command()
    @click.argument("target")
    @click.option("--config", default="scanner/config.yaml")
    @click.option("--db", default="scanner.db")
    @click.option("--program", "program_id", type=int, default=None)
    @click.option("--force", is_flag=True)
    @click.option("--authorize", is_flag=True)
    def _cmd(target, config, db, program_id, force, authorize):
        checks = None if name == "all" else [name]
        _security_run(target, config, db, program_id, force, checks, authorize)
    return _cmd


for _name in ("auth", "authz", "misconfig", "misconfig-lifecycle", "disclosure", "headers", "tls",
              "csp", "cors", "ns-takeover", "storage-takeover", "deserialization", "oauth-attacks", "graphql-schema", "api-testing", "api-bola", "cloud-native", "crown-jewel", "asset-graph", "email-takeover", "dnssec", "fastflux-dga", "cname-chain", "ssti", "prototype-pollution", "mass-assignment", "saml-sso", "websocket-security", "dom-xss", "reflected-xss", "stored-xss", "upload-xss", "executive-reporting", "ssrf-metadata", "all"):
    security_cli.add_command(_security_command(_name), name=_name)


# =====================================================================
# INTELLIGENCE LAYER CLI COMMANDS
# =====================================================================

@click.group("intel")
def intel_cli() -> None:
    """Intelligence engine: graph, scoring, correlation, reasoning, evidence."""


@intel_cli.command("graph")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--asset-type", default=None, help="Filter by asset type")
@click.option("--asset-value", default=None, help="Show neighbors for specific asset value")
@click.option("--depth", type=int, default=2, help="Graph traversal depth")
@click.option("--output", default=None, help="Output file (JSON)")
def intel_graph(target, db, program_id, asset_type, asset_value, depth, output):
    """Show knowledge graph for a program."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    if asset_value:
        # Find asset by value
        with database.session_factory() as session:
            asset = session.query(IntelAsset).filter(
                IntelAsset.program_id == pid,
                IntelAsset.normalized_value == normalize_asset(asset_value),
            ).first()
            if not asset:
                console.print(f"[red]Asset not found: {asset_value}[/red]")
                database.close()
                return
            result = engine.graph.get_neighbors(asset.id, depth)
    elif asset_type:
        assets = engine.graph.get_assets_by_type(asset_type)
        result = {"nodes": assets, "edges": []}
    else:
        # Full graph
        with database.session_factory() as session:
            rels = session.query(IntelRelationship).filter(
                IntelRelationship.program_id == pid
            ).all()
            nodes = {}
            edges = []
            for r in rels:
                for t, v in ((r.src_type, r.src_value), (r.dst_type, r.dst_value)):
                    nodes.setdefault(v, {"id": v, "type": t})
                edges.append({"source": r.src_value, "target": r.dst_value,
                              "relation": r.relationship_type, "confidence": r.confidence})
            result = {"nodes": list(nodes.values()), "edges": edges}

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Graph saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("score")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--asset", default=None, help="Score specific asset value")
@click.option("--limit", type=int, default=20, help="Number of top assets to show")
@click.option("--output", default=None, help="Output file (JSON)")
def intel_score(target, db, program_id, asset, limit, output):
    """Score assets by risk factors."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    if asset:
        with database.session_factory() as session:
            a = session.query(IntelAsset).filter(
                IntelAsset.program_id == pid,
                IntelAsset.normalized_value == normalize_asset(asset),
            ).first()
            if not a:
                console.print(f"[red]Asset not found: {asset}[/red]")
                database.close()
                return
            result = engine.scorer.score_asset(a.id)
    else:
        scores = engine.scorer.score_all_assets()
        result = {"top_assets": scores[:limit], "total_assets": len(scores)}

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Scores saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("snapshot")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--name", default="", help="Snapshot name")
@click.option("--scan-id", type=int, default=None, help="Associated scan ID")
@click.option("--description", default="", help="Snapshot description")
@click.option("--list", "list_snapshots", is_flag=True, help="List all snapshots")
@click.option("--diff", type=int, default=None, help="Show changes for snapshot ID")
@click.option("--output", default=None, help="Output file (JSON)")
def intel_snapshot(target, db, program_id, name, scan_id, description, list_snapshots, diff, output):
    """Create and manage intelligence snapshots for historical comparison."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    if list_snapshots:
        result = engine.change_detector.list_snapshots()
    elif diff:
        result = {"changes": engine.change_detector.get_changes(diff)}
    else:
        snapshot_id = engine.change_detector.create_snapshot(name, scan_id, description)
        result = {"snapshot_id": snapshot_id, "message": f"Created snapshot {snapshot_id}"}

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Result saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("correlate")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--list", "list_groups", is_flag=True, help="List correlation groups")
@click.option("--finding", type=int, default=None, help="Correlate specific finding ID")
@click.option("--validate", type=int, default=None, help="Mark finding as validated (1=confirmed, 0=false_positive)")
@click.option("--output", default=None, help="Output file (JSON)")
def intel_correlate(target, db, program_id, list_groups, finding, validate, output):
    """Manage finding correlations and deduplication."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    if list_groups:
        result = engine.correlator.get_correlation_groups()
    elif finding is not None:
        if validate is not None:
            state = "confirmed" if validate else "false_positive"
            engine.correlator.mark_validation(finding, state)
            result = {"finding": finding, "state": state}
        else:
            result = {"message": "Use --validate to set validation state"}
    else:
        result = {"message": "Use --list or --finding"}

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Result saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("evidence")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--finding", type=int, default=None, help="Evidence for finding ID")
@click.option("--asset", type=int, default=None, help="Evidence for asset ID")
@click.option("--add", is_flag=True, help="Add new evidence")
@click.option("--type", default="http_response", help="Evidence type")
@click.option("--title", default="", help="Evidence title")
@click.option("--description", default="", help="Evidence description")
@click.option("--content", default="", help="Evidence content")
@click.option("--source-module", default="", help="Source module")
@click.option("--source-url", default="", help="Source URL")
@click.option("--output", default=None, help="Output file (JSON)")
def intel_evidence(target, db, program_id, finding, asset, add, type, title, description, content, source_module, source_url, output):
    """Manage evidence records linked to findings and assets."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    if add:
        evidence_id = engine.evidence.add_evidence(
            evidence_type=type,
            title=title,
            description=description,
            content=content,
            asset_id=asset,
            finding_id=finding,
            source_module=source_module,
            source_url=source_url,
        )
        result = {"evidence_id": evidence_id, "message": "Evidence added"}
    elif finding:
        result = {"evidence": engine.evidence.get_evidence_for_finding(finding)}
    elif asset:
        result = {"evidence": engine.evidence.get_evidence_for_asset(asset)}
    else:
        result = {"message": "Use --add, --finding, or --asset"}

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Result saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("reasoning")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--asset", type=int, default=None, help="Asset ID for reasoning")
@click.option("--type", default="hypothesis", type=click.Choice(["hypothesis", "prioritization", "context"]))
@click.option("--title", default="", help="Reasoning title")
@click.option("--description", default="", help="Description")
@click.option("--reasoning", default="", help="Reasoning text")
@click.option("--confidence", type=int, default=50, help="Confidence (0-100)")
@click.option("--priority", type=int, default=0, help="Priority score (0-100)")
@click.option("--evidence-ids", default="", help="Comma-separated supporting evidence IDs")
@click.option("--asset-ids", default="", help="Comma-separated related asset IDs")
@click.option("--list", "list_reasoning", is_flag=True, help="List reasoning for asset")
@click.option("--prioritized", is_flag=True, help="Get prioritized assets")
@click.option("--output", default=None, help="Output file (JSON)")
def intel_reasoning(target, db, program_id, asset, type, title, description, reasoning, confidence, priority, evidence_ids, asset_ids, list_reasoning, prioritized, output):
    """Create and manage AI reasoning records."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    if prioritized:
        result = {"prioritized": engine.reasoning.get_prioritized_assets()}
    elif list_reasoning and asset:
        result = {"reasoning": engine.reasoning.get_reasoning_for_asset(asset)}
    elif asset and reasoning:
        ev_ids = [int(x) for x in evidence_ids.split(",") if x] if evidence_ids else None
        ast_ids = [int(x) for x in asset_ids.split(",") if x] if asset_ids else None

        if type == "hypothesis":
            rid = engine.reasoning.create_hypothesis(
                title=title,
                description=description,
                reasoning=reasoning,
                asset_id=asset,
                confidence=confidence,
                priority_score=priority,
                supporting_evidence_ids=ev_ids,
                related_asset_ids=ast_ids,
            )
            result = {"reasoning_id": rid, "type": "hypothesis"}
        elif type == "prioritization":
            rid = engine.reasoning.create_prioritization(
                title=title,
                asset_id=asset,
                reasoning=reasoning,
                priority_score=priority,
                supporting_evidence_ids=ev_ids,
            )
            result = {"reasoning_id": rid, "type": "prioritization"}
        elif type == "context":
            rid = engine.reasoning.create_context_summary(
                title=title,
                asset_id=asset,
                reasoning=reasoning,
                related_asset_ids=ast_ids,
            )
            result = {"reasoning_id": rid, "type": "context"}
    else:
        result = {"message": "Use --prioritized, --list with --asset, or provide --asset with --reasoning"}

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Result saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("note")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--asset", type=int, default=None, help="Asset ID")
@click.option("--finding", type=int, default=None, help="Finding ID")
@click.option("--type", default="observation", type=click.Choice(["observation", "hypothesis", "investigation", "tagging", "status_update"]))
@click.option("--title", default="", help="Note title")
@click.option("--body", default="", help="Note body")
@click.option("--tags", default="", help="Comma-separated tags")
@click.option("--status", default="open", type=click.Choice(["open", "in_progress", "resolved", "archived"]))
@click.option("--priority", default="medium", type=click.Choice(["low", "medium", "high", "critical"]))
@click.option("--list", "list_notes", is_flag=True, help="List notes for asset")
@click.option("--update-status", type=int, default=None, help="Update note status by ID")
@click.option("--new-status", default="", type=click.Choice(["open", "in_progress", "resolved", "archived"]))
@click.option("--output", default=None, help="Output file (JSON)")
def intel_note(target, db, program_id, asset, finding, type, title, body, tags, status, priority, list_notes, update_status, new_status, output):
    """Manage research notes and investigation workflow."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    if update_status is not None:
        engine.research.update_note_status(update_status, new_status)
        result = {"note_id": update_status, "status": new_status}
    elif list_notes and asset:
        result = {"notes": engine.research.get_notes_for_asset(asset)}
    elif asset and body:
        tag_list = [t.strip() for t in tags.split(",") if t.strip()] if tags else []
        note_id = engine.research.add_note(
            note_type=type,
            title=title,
            body=body,
            asset_id=asset,
            finding_id=finding,
            tags=tag_list,
            status=status,
            priority=priority,
        )
        result = {"note_id": note_id, "message": "Note added"}
    else:
        result = {"message": "Use --list with --asset, --update-status, or provide --asset with --body"}

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Result saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("events")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--list", "list_events", is_flag=True, help="List unprocessed events")
@click.option("--process", type=int, default=None, help="Mark event as processed by ID")
@click.option("--emit", is_flag=True, help="Emit new event")
@click.option("--type", default="new_asset_discovered", help="Event type")
@click.option("--title", default="", help="Event title")
@click.option("--description", default="", help="Event description")
@click.option("--asset-id", type=int, default=None, help="Asset ID")
@click.option("--source-module", default="", help="Source module")
@click.option("--output", default=None, help="Output file (JSON)")
def intel_events(target, db, program_id, list_events, process, emit, type, title, description, asset_id, source_module, output):
    """Manage intelligence events and correlation triggers."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    if list_events:
        result = {"events": engine.events.get_unprocessed_events()}
    elif process is not None:
        engine.events.mark_processed(process)
        result = {"event_id": process, "status": "processed"}
    elif emit:
        event_id = engine.events.emit_event(
            event_type=type,
            title=title,
            description=description,
            asset_id=asset_id,
            source_module=source_module,
        )
        result = {"event_id": event_id, "message": "Event emitted"}
    else:
        result = {"message": "Use --list, --process, or --emit"}

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Result saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("pipeline")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--create", is_flag=True, help="Create new pipeline")
@click.option("--name", default="", help="Pipeline name")
@click.option("--stages", default="discovery,understanding,context,reasoning", help="Comma-separated stages")
@click.option("--start", type=int, default=None, help="Start pipeline by ID")
@click.option("--advance", type=int, default=None, help="Advance pipeline stage by ID")
@click.option("--pause", type=int, default=None, help="Pause pipeline by ID")
@click.option("--status", type=int, default=None, help="Get pipeline status by ID")
@click.option("--output", default=None, help="Output file (JSON)")
def intel_pipeline(target, db, program_id, create, name, stages, start, advance, pause, status, output):
    """Manage intelligence pipelines (pause/resume/partial execution)."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    if create:
        stage_list = [s.strip() for s in stages.split(",") if s.strip()]
        pipeline_id = engine.pipeline.create_pipeline(name or "Intelligence Pipeline", stage_list)
        result = {"pipeline_id": pipeline_id, "stages": stage_list}
    elif start is not None:
        engine.pipeline.start_pipeline(start)
        result = {"pipeline_id": start, "status": "started"}
    elif advance is not None:
        engine.pipeline.advance_stage(advance)
        result = {"pipeline_id": advance, "status": "advanced"}
    elif pause is not None:
        engine.pipeline.pause_pipeline(pause)
        result = {"pipeline_id": pause, "status": "paused"}
    elif status is not None:
        result = engine.pipeline.get_pipeline(status) or {"error": "Pipeline not found"}
    else:
        result = {"message": "Use --create, --start, --advance, --pause, or --status"}

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Result saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("summary")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--output", default=None, help="Output file (JSON)")
def intel_summary(target, db, program_id, output):
    """Get comprehensive intelligence summary for a program."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    result = engine.get_intelligence_summary()

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Summary saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("hypotheses")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--output", default=None, help="Output file (JSON)")
def intel_hypotheses(target, db, program_id, output):
    """Generate investigation hypotheses from contextual analysis."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    result = engine.reasoning.generate_hypotheses_from_context()

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Hypotheses saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("prioritize")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--limit", default=20, help="Number of top priorities to show")
@click.option("--output", default=None, help="Output file (JSON)")
def intel_prioritize(target, db, program_id, limit, output):
    """Prioritize investigation areas based on contextual scoring."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    result = engine.reasoning.prioritize_investigations(limit)

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Priorities saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("understand")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--output", default=None, help="Output file (JSON)")
def intel_understand(target, db, program_id, output):
    """Build application understanding model (areas, journeys, auth boundaries, data flows)."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    result = engine.reasoning.build_application_understanding()

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Understanding model saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("ask")
@click.argument("target")
@click.argument("question")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--output", default=None, help="Output file (JSON)")
def intel_ask(target, db, program_id, question, output):
    """Ask research questions about the application."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    result = engine.reasoning.answer_research_question(question)

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Answer saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("correlate-context")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--output", default=None, help="Output file (JSON)")
def intel_correlate_context(target, db, program_id, output):
    """Build contextual correlations across all module types."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    result = engine.correlation.build_contextual_correlations()

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Correlations saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("compare")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--current-snapshot", type=int, default=None, help="Current snapshot ID (default: latest)")
@click.option("--previous-snapshot", type=int, default=None, help="Previous snapshot ID (default: auto)")
@click.option("--output", default=None, help="Output file (JSON)")
def intel_compare(target, db, program_id, current_snapshot, previous_snapshot, output):
    """Compare current assessment with previous (Intelligence Memory)."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    result = engine.memory.compare_with_previous(current_snapshot or 0, previous_snapshot)

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Comparison saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


@intel_cli.command("report")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--output", default=None, help="Output file (JSON)")
def intel_report(target, db, program_id, output):
    """Generate comprehensive intelligence report (researcher-style output)."""
    database = Database(db)
    pid = program_id or database.create_program(target)
    engine = IntelligenceEngine(database, pid)

    result = engine.report.generate_full_report()

    if output:
        Path(output).write_text(json.dumps(result, indent=2))
        console.print(f"[green]Report saved to {output}[/green]")
    else:
        console.print(json.dumps(result, indent=2))
    database.close()


# Add imports needed for intel commands
from .platform.intel.intelligence import normalize_asset
from .platform.intel.intelligence_engine import (
    IntelAsset,
    IntelligenceEngine,
    IntelRelationship,
)


@workflow.command("report")
@click.argument("target")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--force", is_flag=True)
@click.option("--output", default=None)
@click.option("--authorize", is_flag=True)
def workflow_report(target, config, db, program_id, force, output, authorize):
    _workflow_run(target, config, db, program_id, force, (), output, ["report"], authorize)


@workflow.command("full")
@click.argument("target")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--force", is_flag=True)
@click.option("--check", "check", multiple=True,
              type=click.Choice(["headers", "tls", "cors", "csp", "info"]))
@click.option("--output", default=None)
@click.option("--authorize", is_flag=True)
def workflow_full(target, config, db, program_id, force, check, output, authorize):
    _workflow_run(target, config, db, program_id, force, check, output,
                  ["recon", "crawl", "intelligence", "takeover", "security", "report"], authorize)


@workflow.command("status")
@click.argument("target")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
def workflow_status(target, db, program_id):
    database = Database(db)
    pid = program_id or database.create_program(target)
    for row in database.workflow_list(pid, target):
        console.print(f"[bold]{row['module']}[/bold]: {row['status']}")
    database.close()


@click.group()
def execution() -> None:
    """Assessment Execution Kernel: executions, nodes, and proposals."""


@execution.command("list")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--limit", type=int, default=50)
@click.option("--offset", type=int, default=0)
@click.option("--json", "as_json", is_flag=True)
def execution_list(db: str, program_id: int, limit: int, offset: int,
                   as_json: bool) -> None:
    import json

    from .core.execution_store import ExecutionStore

    database = Database(db)
    try:
        rows = ExecutionStore(database).list_executions(
            program_id, limit=limit, offset=offset)
        if as_json:
            click.echo(json.dumps(rows, indent=2, default=str))
        else:
            for row in rows:
                console.print(
                    f"[bold]{row['id']}[/bold] {row['status']} "
                    f"{row['root']} trigger={row['trigger']} "
                    f"created={row['created_at']}")
    finally:
        database.close()


@execution.command("show")
@click.option("--db", default="scanner.db")
@click.option("--execution-id", type=int, required=True)
@click.option("--json", "as_json", is_flag=True)
def execution_show(db: str, execution_id: int, as_json: bool) -> None:
    import json

    from .core.execution_store import ExecutionStore

    database = Database(db)
    try:
        status = ExecutionStore(database).execution_status(execution_id)
        if status["execution"] is None:
            raise click.ClickException(f"execution {execution_id} not found")
        if as_json:
            click.echo(json.dumps(status, indent=2, default=str))
        else:
            ex = status["execution"]
            console.print(
                f"[bold]Execution {ex['id']}[/bold]: {ex['status']} "
                f"root={ex['root']} trigger={ex['trigger']} "
                f"progress={status['progress']:.0%} counts={status['counts']}")
            for node in status["nodes"]:
                console.print(
                    f"  {node['node_key']} ({node['kind']}): "
                    f"{node['status']} attempts={node['attempts']}"
                    f"{' error=' + node['error'] if node.get('error') else ''}")
    finally:
        database.close()


@execution.command("cancel")
@click.option("--db", default="scanner.db")
@click.option("--execution-id", type=int, required=True)
def execution_cancel(db: str, execution_id: int) -> None:
    from .core.execution_store import ExecutionStore

    database = Database(db)
    try:
        store = ExecutionStore(database)
        if store.get_execution(execution_id) is None:
            raise click.ClickException(f"execution {execution_id} not found")
        store.cancel_execution(execution_id)
        click.echo(f"execution {execution_id} cancelled")
    finally:
        database.close()


@execution.command("proposals")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--disposition", default=None)
@click.option("--limit", type=int, default=50)
@click.option("--offset", type=int, default=0)
@click.option("--json", "as_json", is_flag=True)
def execution_proposals(db: str, program_id: int, disposition: str | None,
                        limit: int, offset: int, as_json: bool) -> None:
    import json

    from .core.execution_store import ExecutionStore

    database = Database(db)
    try:
        rows = ExecutionStore(database).list_proposals(
            program_id, disposition=disposition, limit=limit, offset=offset)
        if as_json:
            click.echo(json.dumps(rows, indent=2, default=str))
        else:
            for row in rows:
                console.print(
                    f"[bold]{row['id']}[/bold] {row['disposition']} "
                    f"{row['engine_kind']} confidence={row['confidence']} "
                    f"reason={row['reason'] or '-'}")
    finally:
        database.close()


@execution.command("decide")
@click.option("--db", default="scanner.db")
@click.option("--proposal-id", type=int, required=True)
@click.option("--decision", type=click.Choice(["approved", "rejected"]),
              required=True)
@click.option("--reason", default="")
def execution_decide(db: str, proposal_id: int, decision: str,
                     reason: str) -> None:
    from .platform.execution.service import ExecutionService

    database = Database(db)
    try:
        row = ExecutionService(database).decide_proposal(
            proposal_id, decision == "approved", reason=reason)
        if row is None:
            raise click.ClickException(f"proposal {proposal_id} not found")
        click.echo(f"proposal {proposal_id} -> {row['disposition']}")
    finally:
        database.close()


@execution.command("run-workflow")
@click.argument("target")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--module", "modules", multiple=True, required=True)
@click.option("--force", is_flag=True)
@click.option("--authorize", is_flag=True)
@click.option("--json", "as_json", is_flag=True)
def execution_run_workflow(target: str, config: str, db: str,
                           program_id: int | None, modules: tuple,
                           force: bool, authorize: bool, as_json: bool) -> None:
    """Run workflow modules through the AEK (via the WorkflowEngine adapter)."""
    import json

    from .core.execution_store import ExecutionStore

    _workflow_run(target, config, db, program_id, force, (), None,
                  list(modules), authorize)
    database = Database(db)
    try:
        pid = program_id or database.create_program(target)
        rows = ExecutionStore(database).list_executions(pid, limit=1)
        if rows and as_json:
            status = ExecutionStore(database).execution_status(rows[0]["id"])
            click.echo(json.dumps(status, indent=2, default=str))
        elif rows:
            click.echo(f"execution {rows[0]['id']}: {rows[0]['status']}")
    finally:
        database.close()


@click.group()
def scan() -> None:
    """Full scan and modular workflow commands."""


scan.add_command(main, name="full")
scan.add_command(workflow_recon, name="recon")
scan.add_command(workflow_crawl, name="crawl")
scan.add_command(workflow_intelligence, name="intelligence")
scan.add_command(workflow_takeover, name="takeover")
scan.add_command(security_cli, name="security")
scan.add_command(intel_cli, name="intel")
scan.add_command(workflow_report, name="report")

# Merge automation workflow commands (spec 18) into the workflow group.
from .cli.operations import automation as _automation_cli

for _ac_name, _ac_cmd in _automation_cli.commands.items():
    workflow.add_command(_ac_cmd, name=_ac_name)

# Research platform commands (endpoint/research groups; findings explain/
# validate and attack-paths chain attach inside research_cli).
from .cli.research_cli import endpoint as _endpoint_cli
from .cli.research_cli import research as _research_cli

# Engine ecosystem commands (engine register/list/assess/health).
from .engine_ecosystem.cli import engine_group as _engine_cli

cli.add_command(_endpoint_cli)
cli.add_command(_research_cli)
cli.add_command(_engine_cli)
cli.add_command(version_cmd)
cli.add_command(check_update_cmd)
cli.add_command(update_cmd)
cli.add_command(rollback_cmd)

cli.add_command(scan)
cli.add_command(workflow)
@click.group()
def graph() -> None:
    """Canonical asset/evidence graph: merged nodes, edges, and legacy sync."""


@graph.command("stats")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--json", "as_json", is_flag=True)
def graph_stats(db: str, program_id: int, as_json: bool) -> None:
    import json

    from .core.canonical_graph_store import CanonicalGraphStore

    database = Database(db)
    try:
        stats = CanonicalGraphStore(database).stats(program_id)
        if as_json:
            click.echo(json.dumps(stats, indent=2, default=str))
        else:
            console.print(
                f"[bold]Graph program {program_id}[/bold]: "
                f"nodes={stats['nodes']} edges={stats['edges']} "
                f"sources={stats['sources']}")
            for kind, count in sorted(stats["by_kind"].items()):
                console.print(f"  {kind}: {count}")
            if stats["by_severity"]:
                console.print(f"  severities={stats['by_severity']}")
    finally:
        database.close()


@graph.command("list")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", default=None, help="host|url|ip|service|finding|evidence|technology|asset")
@click.option("--severity", default=None)
@click.option("--limit", type=int, default=50)
@click.option("--offset", type=int, default=0)
@click.option("--json", "as_json", is_flag=True)
def graph_list(db: str, program_id: int, kind: str | None,
               severity: str | None, limit: int, offset: int,
               as_json: bool) -> None:
    import json

    from .core.canonical_graph_store import CanonicalGraphStore

    database = Database(db)
    try:
        rows = CanonicalGraphStore(database).list_nodes(
            program_id, kind=kind, severity=severity,
            limit=limit, offset=offset)
        if as_json:
            click.echo(json.dumps(rows, indent=2, default=str))
        else:
            for row in rows:
                console.print(
                    f"[bold]{row['id']}[/bold] {row['kind']} {row['key']} "
                    f"status={row['status']} severity={row['severity']} "
                    f"confidence={row['confidence']} "
                    f"sources={len(row.get('sources') or [])}")
            if not rows:
                console.print("no graph nodes (run `graph sync` first)")
    finally:
        database.close()


@graph.command("show")
@click.option("--db", default="scanner.db")
@click.option("--node-id", type=int, required=True)
@click.option("--json", "as_json", is_flag=True)
def graph_show(db: str, node_id: int, as_json: bool) -> None:
    import json

    from .core.canonical_graph_store import CanonicalGraphStore

    database = Database(db)
    try:
        node = CanonicalGraphStore(database).get_node(node_id)
        if node is None:
            raise click.ClickException(f"graph node {node_id} not found")
        if as_json:
            click.echo(json.dumps(node, indent=2, default=str))
        else:
            console.print(
                f"[bold]Node {node['id']}[/bold] {node['kind']} {node['key']}")
            console.print(
                f"  label={node['label']} status={node['status']} "
                f"severity={node['severity']} confidence={node['confidence']}")
            console.print(f"  attributes={node['attributes']}")
            for src in node.get("sources") or []:
                console.print(
                    f"  ← {src['source_table']}:{src['source_id']}"
                    f"{' (' + src['source_module'] + ')' if src['source_module'] else ''}")
    finally:
        database.close()


@graph.command("neighbors")
@click.option("--db", default="scanner.db")
@click.option("--node-id", type=int, required=True)
@click.option("--depth", type=int, default=1)
@click.option("--json", "as_json", is_flag=True)
def graph_neighbors(db: str, node_id: int, depth: int, as_json: bool) -> None:
    import json

    from .core.canonical_graph_store import CanonicalGraphStore

    database = Database(db)
    try:
        result = CanonicalGraphStore(database).neighbors(node_id, depth=depth)
        if result["node"] is None:
            raise click.ClickException(f"graph node {node_id} not found")
        if as_json:
            click.echo(json.dumps(result, indent=2, default=str))
        else:
            by_id = {n["id"]: n for n in result["nodes"]}
            for edge in result["edges"]:
                src = by_id.get(edge["src_node_id"], {}).get("key", edge["src_node_id"])
                dst = by_id.get(edge["dst_node_id"], {}).get("key", edge["dst_node_id"])
                console.print(f"  {src} -[{edge['relation']}]-> {dst}")
            console.print(
                f"nodes={len(result['nodes'])} edges={len(result['edges'])}")
    finally:
        database.close()


@graph.command("find")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", required=True)
@click.option("--key", required=True)
@click.option("--json", "as_json", is_flag=True)
def graph_find(db: str, program_id: int, kind: str, key: str,
               as_json: bool) -> None:
    import json

    from .core.canonical_graph_store import CanonicalGraphStore

    database = Database(db)
    try:
        node = CanonicalGraphStore(database).find_node(program_id, kind, key)
        if node is None:
            raise click.ClickException(f"no {kind} node for key {key!r}")
        if as_json:
            click.echo(json.dumps(node, indent=2, default=str))
        else:
            console.print(
                f"[bold]{node['id']}[/bold] {node['kind']} {node['key']} "
                f"status={node['status']} severity={node['severity']}")
    finally:
        database.close()


@graph.command("sync")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None,
              help="Program to sync; omit to sync every program")
@click.option("--json", "as_json", is_flag=True)
def graph_sync(db: str, program_id: int | None, as_json: bool) -> None:
    import json

    from .core.canonical_graph_store import CanonicalGraphStore

    database = Database(db)
    try:
        store = CanonicalGraphStore(database)
        if program_id is not None:
            results = [store.sync_program(program_id)]
        else:
            results = store.sync_all_programs()
        if as_json:
            click.echo(json.dumps(results, indent=2, default=str))
        else:
            for r in results:
                click.echo(
                    f"program {r['program_id']}: nodes={r['nodes']} "
                    f"edges={r['edges']} graph_sources={r['graph_sources']} "
                    f"synced={r['sources']}")
    finally:
        database.close()


cli.add_command(execution)
cli.add_command(graph)
cli.add_command(platform)
cli.add_command(config)
cli.add_command(db)
cli.add_command(report)
cli.add_command(serve)
cli.add_command(worker)
cli.add_command(health)
cli.add_command(interactive)
cli.add_command(console_cmd)
cli.add_command(repl)
cli.add_command(shell)
cli.add_command(reference)
cli.add_command(tasks)
cli.add_command(intel)
cli.add_command(validate)
cli.add_command(claim)
cli.add_command(fingerprints)
cli.add_command(engagement)
cli.add_command(program)
cli.add_command(team)
cli.add_command(tenant)
cli.add_command(intelligence)
cli.add_command(recon)
cli.add_command(js)
cli.add_command(api)
cli.add_command(access)
cli.add_command(auth)
cli.add_command(vuln)
cli.add_command(vuln_chain)
cli.add_command(auth_profile)
cli.add_command(baseline)
cli.add_command(oob)
cli.add_command(evasion)
cli.add_command(api_test)
cli.add_command(browser)
cli.add_command(tech)
cli.add_command(kb)
cli.add_command(dashboard)
cli.add_command(analytics)
cli.add_command(quality)
cli.add_command(parameters)
cli.add_command(http)
cli.add_command(network)
cli.add_command(email)
cli.add_command(web_intel)
cli.add_command(crawl)
cli.add_command(asset)
cli.add_command(findings)
cli.add_command(evidence)
cli.add_command(reports)
cli.add_command(timeline)
cli.add_command(attack_paths)
cli.add_command(cloud)
cli.add_command(protocol)
cli.add_command(storage)
cli.add_command(graphql)
cli.add_command(historical)
cli.add_command(gui)
cli.add_command(assess)
cli.add_command(schedule)
cli.add_command(apikey)
cli.add_command(queue)
cli.add_command(clientside)
cli.add_command(supplychain)
cli.add_command(business_logic)
cli.add_command(monitor)
cli.add_command(hunt)
cli.add_command(contracts)
cli.add_command(knowledge)
cli.add_command(mobile)


def entrypoint() -> None:
    """Console entry point shared by ``python -m scanner.main`` and the
    frozen ``Enumerator.exe`` launcher: known group names dispatch to the
    Click group, a bare target runs the legacy full-scan command, and no
    arguments opens the persistent interactive console session.
    """
    import sys
    known = {"scan", "workflow", "platform", "config", "db", "report", "serve", "worker",
             "tasks", "intel", "validate", "claim", "fingerprints", "engagement",
             "program", "team", "tenant", "intelligence", "asset", "recon", "js", "api", "access", "http", "network", "email", "web-intel", "crawl", "health", "interactive", "gui", "assess",
             "findings", "evidence", "reports", "timeline", "attack-paths", "cloud", "storage", "graphql", "historical", "auth", "vuln", "browser", "parameters", "console",
             "tech", "kb", "dashboard", "analytics", "quality", "schedule", "apikey", "queue", "repl", "shell", "reference", "auth-profile", "vuln-chain", "baseline", "oob", "evasion", "protocol", "api_test", "api-test", "clientside", "supplychain", "supply-chain", "business_logic", "business-logic", "monitor", "hunt", "contracts", "knowledge", "mobile", "endpoint", "research", "version", "check-update", "update", "rollback", "--version", "-V", "engine"}
    if len(sys.argv) > 1 and sys.argv[1] in known:
        cli()
    elif len(sys.argv) > 1:
        main()
    else:
        from .cli.console import run_console

        run_console()


if __name__ == "__main__":
    entrypoint()
