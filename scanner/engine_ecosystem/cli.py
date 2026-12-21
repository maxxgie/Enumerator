"""CLI commands for engine management and assessment."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import click

from .contracts import (
    EngineCapability,
    EngineDescriptor,
    EngineType,
)
from .engines import SubfinderEngine, ZapEngine
from .manager import EngineManager
from .orchestrator import AssessmentScope, DetectionOrchestrator


def _register_builtin_engines(manager: EngineManager) -> None:
    """Register built-in engines (e.g. OWASP ZAP) with the manager.

    Engines that fail install_check are still registered (so they appear in
    `engine list`) but will report unhealthy until their external binary is
    available.
    """
    zap_descriptor = EngineDescriptor(
        engine_id="zap",
        name="OWASP ZAP",
        version="2.17.1",
        engine_type=EngineType.DAST,
        description="OWASP Zed Attack Proxy — web application security scanner",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.ACTIVE_SCAN,
            EngineCapability.PASSIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
        required_config_keys=frozenset(),
        optional_config_keys=frozenset({
            "zap_binary", "zap_host", "zap_port", "zap_api_key",
            "zap_start_timeout_seconds", "zap_scan_timeout_seconds",
            "zap_http_timeout_seconds", "enable_spider", "enable_ajax_spider",
            "enable_active_scan", "scan_policy_name", "max_spider_children",
            "context_name", "record_to_db",
        }),
        default_config={
            "zap_host": "127.0.0.1",
            "zap_port": 8080,
            "zap_start_timeout_seconds": 180,
            "zap_scan_timeout_seconds": 600,
            "zap_http_timeout_seconds": 10,
            "enable_spider": True,
            "enable_ajax_spider": False,
            "enable_active_scan": True,
            "scan_policy_name": "Default Policy",
            "max_spider_children": 10,
            "record_to_db": True,
        },
        external_dependencies=["zaproxy (bundled at engines/zap/ZAP_2.17.1/)"],
    )
    zap_engine = ZapEngine(zap_descriptor)
    manager.register_engine(zap_engine, enabled=True, auto_start=False,
                            tags={"dast", "web", "zap"}, priority=10)

    subfinder_descriptor = EngineDescriptor(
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
        required_config_keys=frozenset(),
        optional_config_keys=frozenset({
            "subfinder_binary", "subfinder_timeout_seconds",
            "subfinder_threads", "subfinder_silent", "subfinder_json",
            "subfinder_sources", "subfinder_exclude_sources",
            "subfinder_recursive", "record_to_db", "confidence",
        }),
        default_config={
            "subfinder_timeout_seconds": 300,
            "subfinder_threads": 10,
            "subfinder_silent": True,
            "subfinder_json": True,
            "subfinder_recursive": False,
            "record_to_db": True,
            "confidence": 0.75,
        },
        external_dependencies=[
            "subfinder (https://github.com/projectdiscovery/subfinder)"
        ],
    )
    subfinder_engine = SubfinderEngine(subfinder_descriptor)
    manager.register_engine(subfinder_engine, enabled=True, auto_start=False,
                            tags={"recon", "subdomain", "subfinder"},
                            priority=20)


@click.group(name="engine")
def engine_group() -> None:
    """Engine ecosystem management commands."""


@engine_group.command("register")
@click.argument("engine_id", required=False)
@click.argument("name", required=False)
@click.argument("engine_type", required=False)
@click.option("--version", default="0.1.0", help="Engine version")
@click.option("--description", default="", help="Engine description")
@click.option("--enabled/--disabled", default=True, help="Enable or disable")
def engine_register(engine_id: str | None, name: str | None,
                    engine_type: str | None, version: str, description: str,
                    enabled: bool) -> None:
    """Register built-in and custom engines.

    With no arguments, registers the built-in OWASP ZAP engine.
    With arguments, registers a custom engine (placeholder).
    """
    manager = EngineManager()
    _register_builtin_engines(manager)

    if engine_id is None:
        # Just report what's registered
        click.echo("Built-in engines registered:")
        for reg in manager.list_engines():
            click.echo(f"  {reg.engine.engine_id} ({reg.engine.name} "
                       f"v{reg.engine.version}) type={reg.descriptor.engine_type.value}")
        return

    if name is None or engine_type is None:
        click.echo("Error: --name and --engine-type are required for custom engines.",
                   err=True)
        raise SystemExit(1)

    try:
        EngineType(engine_type)
    except ValueError:
        click.echo(f"Error: unknown engine type '{engine_type}'. "
                   f"Valid types: {', '.join(t.value for t in EngineType)}",
                   err=True)
        raise SystemExit(1)

    # Custom engines are registered without a concrete implementation —
    # they serve as placeholders until a concrete class is provided.
    click.echo(f"Registered custom engine placeholder: {engine_id} ({name})")
    click.echo("Concrete engine class must be supplied programmatically.")


@engine_group.command("list")
def engine_list() -> None:
    """List registered engines."""
    manager = EngineManager()
    _register_builtin_engines(manager)
    engines = manager.list_engines()
    if not engines:
        click.echo("No engines registered.")
        return
    click.echo("Registered engines:")
    for reg in engines:
        click.echo(f"  {reg.engine.engine_id} ({reg.engine.name} "
                   f"v{reg.engine.version})")
        click.echo(f"    type={reg.descriptor.engine_type.value} "
                   f"enabled={reg.enabled} priority={reg.priority}")
        click.echo(f"    tags={', '.join(sorted(reg.tags)) or '(none)'}")
        click.echo(f"    status={reg.engine.status.value}")


@engine_group.command("assess")
@click.argument("targets", nargs=-1, required=True)
@click.option("--assessment-id", default=None, help="Custom assessment ID")
@click.option("--include-subdomains/--no-subdomains", default=True)
@click.option("--max-concurrent", default=5, type=int,
              help="Max concurrent engines")
@click.option("--timeout", default=600, type=int, help="Timeout seconds")
@click.option("--json", "as_json", is_flag=True, help="Output JSON")
def engine_assess(targets: tuple[str, ...], assessment_id: str | None,
                  include_subdomains: bool, max_concurrent: int,
                  timeout: int, as_json: bool) -> None:
    """Run an assessment against TARGETS using registered engines.

    The built-in OWASP ZAP engine is automatically registered and used
    when available. ZAP results flow through the intelligence layer,
    findings lifecycle, and reporting pipeline.
    """
    from .intelligence_layer import IntelligenceLayer
    from .validation_framework import ValidationFramework

    manager = EngineManager()
    _register_builtin_engines(manager)

    orchestrator = DetectionOrchestrator(
        manager,
        intelligence=IntelligenceLayer(),
        validation=ValidationFramework(),
    )
    scope = AssessmentScope(
        targets=list(targets),
        include_subdomains=include_subdomains,
        max_concurrent_engines=max_concurrent,
        timeout_seconds=timeout,
    )
    result = asyncio.run(orchestrator.assess(scope, assessment_id))

    if as_json:
        click.echo(json.dumps({
            "assessment_id": result.assessment_id,
            "status": result.status,
            "engine_results": {
                k: [r.to_dict() for r in v]
                for k, v in result.engine_results.items()
            },
            "unified_results": [r.to_dict() for r in result.unified_results],
            "error": result.error,
        }, indent=2, default=str))
    else:
        click.echo(f"Assessment {result.assessment_id}: {result.status}")
        click.echo(f"  targets: {', '.join(targets)}")
        click.echo(f"  unified results: {len(result.unified_results)}")
        for engine_id, results in result.engine_results.items():
            click.echo(f"  {engine_id}: {len(results)} result(s)")
        if result.error:
            click.echo(f"  error: {result.error}")


@engine_group.command("start")
@click.argument("engine_id")
def engine_start(engine_id: str) -> None:
    """Start a registered engine."""
    import asyncio as _asyncio

    manager = EngineManager()
    _register_builtin_engines(manager)
    ok = _asyncio.run(manager.start_engine(engine_id))
    if ok:
        click.echo(f"Engine {engine_id} started.")
    else:
        click.echo(f"Engine {engine_id} could not be started.", err=True)
        raise SystemExit(1)


@engine_group.command("stop")
@click.argument("engine_id")
@click.option("--timeout", default=30, type=int, help="Stop timeout seconds")
def engine_stop(engine_id: str, timeout: int) -> None:
    """Stop a registered engine."""
    import asyncio as _asyncio

    manager = EngineManager()
    _register_builtin_engines(manager)
    ok = _asyncio.run(manager.stop_engine(engine_id, timeout_seconds=timeout))
    if ok:
        click.echo(f"Engine {engine_id} stopped.")
    else:
        click.echo(f"Engine {engine_id} could not be stopped.", err=True)
        raise SystemExit(1)


@engine_group.command("restart")
@click.argument("engine_id")
@click.option("--timeout", default=60, type=int, help="Restart timeout seconds")
def engine_restart(engine_id: str, timeout: int) -> None:
    """Restart a registered engine."""
    import asyncio as _asyncio

    manager = EngineManager()
    _register_builtin_engines(manager)
    engine = manager.get_engine(engine_id)
    if engine is None:
        click.echo(f"Unknown engine {engine_id}.", err=True)
        raise SystemExit(1)
    try:
        _asyncio.run(engine.restart(timeout_seconds=timeout))
        click.echo(f"Engine {engine_id} restarted.")
    except Exception as exc:
        click.echo(f"Failed to restart {engine_id}: {exc}", err=True)
        raise SystemExit(1)


@engine_group.command("test")
@click.argument("engine_id")
def engine_test(engine_id: str) -> None:
    """Test an engine (install check + health check)."""
    import asyncio as _asyncio

    manager = EngineManager()
    _register_builtin_engines(manager)
    engine = manager.get_engine(engine_id)
    if engine is None:
        click.echo(f"Unknown engine {engine_id}.", err=True)
        raise SystemExit(1)

    async def _run() -> None:
        installed = await engine.install_check()
        click.echo(f"Install check: {'PASS' if installed else 'FAIL'}")
        if installed:
            health = await engine.health_check()
            click.echo(f"Health: {health.status.value} — {health.message}")
            if health.metrics:
                for k, v in health.metrics.items():
                    click.echo(f"  {k}: {v}")

    _asyncio.run(_run())


@engine_group.command("logs")
@click.argument("engine_id")
def engine_logs(engine_id: str) -> None:
    """Show recent logs for an engine."""
    manager = EngineManager()
    _register_builtin_engines(manager)
    engine = manager.get_engine(engine_id)
    if engine is None:
        click.echo(f"Unknown engine {engine_id}.", err=True)
        raise SystemExit(1)
    logs: list[str] = getattr(engine, "get_logs", list)()
    if not logs:
        click.echo(f"No logs for engine {engine_id}.")
        return
    click.echo(f"Logs for {engine_id}:")
    for line in logs[-50:]:
        click.echo(line)


@engine_group.command("summary")
def engine_summary() -> None:
    """Show engine manager summary."""
    import json as _json

    manager = EngineManager()
    _register_builtin_engines(manager)
    click.echo(_json.dumps(manager.summary(), indent=2, default=str))


@engine_group.command("health")
def engine_health() -> None:
    """Check health of all registered engines."""
    import asyncio as _asyncio

    manager = EngineManager()
    _register_builtin_engines(manager)
    results = _asyncio.run(manager.health_check_all())
    if not results:
        click.echo("No engines registered.")
        return
    click.echo("Engine health:")
    for engine_id, health in results.items():
        click.echo(f"  {engine_id}: {health.status.value} — {health.message}")


@engine_group.command("status")
@click.argument("engine_id", required=False)
def engine_status(engine_id: str | None) -> None:
    """Show installation status and version for engines."""
    from .installer import EngineInstaller
    installer = EngineInstaller()
    engines = [engine_id] if engine_id else ["subfinder", "zap"]
    for eid in engines:
        st = installer.status(eid)
        click.echo(f"Engine: {st.get('name', eid)}")
        click.echo(f"  Vendor: {st.get('vendor', 'Unknown')}")
        click.echo(f"  Type: {st.get('type', 'unknown')}")
        click.echo(f"  Installed: {'Yes' if st.get('installed') else 'No'}")
        click.echo(f"  Version: {st.get('version', 'unknown')}")
        click.echo(f"  Path: {st.get('path', 'not found')}")
        click.echo(f"  Last Checked: {st.get('last_checked', '')}")
        click.echo("")


@engine_group.command("install")
@click.argument("engine_id")
def engine_install(engine_id: str) -> None:
    """Install or download an official engine (e.g. subfinder)."""
    from .installer import EngineInstaller
    installer = EngineInstaller()
    if engine_id.lower() == "subfinder":
        st = installer.status("subfinder")
        if st.get("installed") and st.get("validated"):
            click.echo(
                f"[green]Subfinder already installed and validated "
                f"(v{st.get('version', 'unknown')}).[/green]"
            )
            click.echo(f"  Path: {st.get('path', 'unknown')}")
            return

        click.echo("[+] Installing official Subfinder...")
        success = installer.install_subfinder()
        st = installer.status("subfinder")
        if success and st.get("validated"):
            click.echo("[+] Downloading Subfinder... done")
            click.echo("[+] Extracting binary... done")
            click.echo("[+] Installing to engines/subfinder/... done")
            click.echo(
                f"[+] Validating installation... v{st.get('version', 'unknown')} detected"
            )
            click.echo("[+] Engine registered successfully")
            click.echo(f"  Path: {st.get('path', 'unknown')}")
            click.echo(f"  Platform: {st.get('platform', 'unknown')}")
            click.echo(f"  Architecture: {st.get('architecture', 'unknown')}")
        else:
            click.echo(
                "[red]Subfinder installation failed.[/red]"
                " Check logs for details."
            )
            raise SystemExit(1)
    else:
        click.echo(f"Installation for engine '{engine_id}' not implemented yet.", err=True)
        raise SystemExit(1)


@engine_group.command("validate")
@click.argument("engine_id")
def engine_validate(engine_id: str) -> None:
    """Validate an installed engine binary."""
    from .installer import EngineInstaller
    installer = EngineInstaller()
    binary = installer.locate_binary(engine_id)
    if not binary:
        click.echo(f"[red]Engine '{engine_id}' binary not found.[/red]")
        raise SystemExit(1)
    click.echo(f"[+] Validating {engine_id} at {binary}...")
    result = installer.validate_installation(engine_id, binary)
    if result["valid"]:
        click.echo(
            f"[green]{engine_id} v{result['version']} is valid.[/green]"
        )
        click.echo(f"  Exit code: {result['exit_code']}")
    else:
        click.echo(f"[red]{engine_id} validation failed.[/red]")
        if result["error"]:
            click.echo(f"  Error: {result['error']}")
        if result["stderr"]:
            click.echo(f"  Stderr: {result['stderr'][:200]}")
        raise SystemExit(1)


@engine_group.command("update")
@click.argument("engine_id")
def engine_update(engine_id: str) -> None:
    """Update an official engine to the latest version."""
    from .installer import EngineInstaller
    installer = EngineInstaller()
    click.echo(f"[+] Updating engine {engine_id}...")
    success = installer.update_engine(engine_id)
    st = installer.status(engine_id)
    if success and st.get("validated"):
        click.echo(
            f"[green]Engine {engine_id} updated to v{st.get('version', 'unknown')}.[/green]"
        )
    else:
        click.echo(f"[red]Failed to update engine {engine_id}.[/red]", err=True)
        raise SystemExit(1)


def register_cli(cli_group: Any) -> None:
    """Register engine commands onto a Click group."""
    cli_group.add_command(engine_group)
