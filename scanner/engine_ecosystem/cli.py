"""CLI commands for engine management and assessment."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import click

from .builtin import BuiltinEngines
from .catalog import ENGINE_CATALOG, catalog_entry
from .settings import (
    engine_settings,
    parse_engine_setting,
    update_engine_settings,
)
from .contracts import (
    EngineType,
)
from .manager import EngineManager
from .orchestrator import AssessmentScope, DetectionOrchestrator


def _register_builtin_engines(manager: EngineManager) -> None:
    """Register built-in engines with the manager.

    The engine list is derived from :class:`BuiltinEngines` so adding a new
    built-in engine requires touching only that registry — every built-in
    appears in `engine list` and reports unhealthy until its external binary is
    available.
    """
    for builtin in BuiltinEngines.ALL:
        engine = builtin.engine_cls(builtin.descriptor)
        manager.register_engine(
            engine,
            enabled=True,
            auto_start=False,
            tags=builtin.tags,
            priority=builtin.priority,
        )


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
    engines = ([engine_id.lower()] if engine_id
               else [entry.engine_id for entry in ENGINE_CATALOG])
    for eid in engines:
        st = installer.inspect(eid)
        click.echo(f"Engine: {st.get('name', eid)}")
        click.echo(f"  Vendor: {st.get('vendor', 'Unknown')}")
        click.echo(f"  Type: {st.get('type', 'unknown')}")
        click.echo(f"  Installed: {'Yes' if st.get('installed') else 'No'}")
        click.echo(f"  Validated: {'Yes' if st.get('validated') else 'No'}")
        click.echo(f"  Adapter: {'Yes' if st.get('adapter') else 'No'}")
        click.echo(f"  Version: {st.get('version') or 'unknown'}")
        click.echo(f"  Path: {st.get('path') or 'not found'}")
        click.echo(f"  Last Checked: {st.get('last_checked', '')}")
        click.echo("")


@engine_group.command("install")
@click.argument("engine_id")
def engine_install(engine_id: str) -> None:
    """Install or download an official engine (e.g. subfinder)."""
    from .installer import EngineInstaller
    installer = EngineInstaller()
    eid = engine_id.lower()
    entry = catalog_entry(eid)
    if entry is None:
        click.echo(f"Unknown engine '{engine_id}'.", err=True)
        raise SystemExit(1)
    st = installer.inspect(eid)
    if st.get("installed") and st.get("validated"):
        click.echo(
            f"[green]{entry.name} already installed and validated "
            f"(v{st.get('version', 'unknown')}).[/green]"
        )
        click.echo(f"  Path: {st.get('path', 'unknown')}")
        return
    if entry.install_method == "manual":
        click.echo(f"{entry.name} must be installed manually.", err=True)
        if entry.install_hint:
            click.echo(f"  Hint: {entry.install_hint}", err=True)
        raise SystemExit(1)
    click.echo(f"[+] Installing official {entry.name}...")
    success = installer.install_engine(eid)
    st = installer.inspect(eid)
    if success and (st.get("validated") or entry.install_method == "builtin"):
        click.echo(
            f"[+] {entry.name} v{st.get('version', 'unknown')} installed and validated"
        )
        click.echo(f"  Path: {st.get('path') or 'builtin'}")
        click.echo(f"  Platform: {st.get('platform', 'unknown')}")
        click.echo(f"  Architecture: {st.get('architecture', 'unknown')}")
    else:
        click.echo(
            f"[red]{entry.name} installation failed.[/red] Check logs for details."
        )
        if entry.install_hint:
            click.echo(f"  Hint: {entry.install_hint}", err=True)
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


@engine_group.command("config")
@click.argument("engine_id")
@click.option("--set", "set_values", multiple=True, metavar="KEY=VALUE",
              help="Set one engine setting (repeatable).")
@click.option("--unset", "unset_keys", multiple=True, metavar="KEY",
              help="Remove a saved override so the default applies.")
@click.option("--config", "config_path", default="scanner/config.yaml",
              help="Path to config.yaml")
@click.option("--json", "as_json", is_flag=True, help="Output JSON")
def engine_config(engine_id: str, set_values: tuple[str, ...],
                  unset_keys: tuple[str, ...], config_path: str,
                  as_json: bool) -> None:
    """Show or update per-engine settings stored under engines.<id>.

    Uses the same schema, validation and config.yaml location as the GUI
    Engine Settings screen.
    """
    entry = catalog_entry(engine_id)
    if entry is None:
        raise click.ClickException(f"unknown engine: {engine_id}")
    updates: dict[str, Any] = {}
    try:
        for item in set_values:
            if "=" not in item:
                raise ValueError(f"expected KEY=VALUE, got: {item}")
            key, text = item.split("=", 1)
            updates[key.strip()] = parse_engine_setting(
                entry, key.strip(), text)
        if updates or unset_keys:
            result = update_engine_settings(entry, config_path, updates,
                                            unset_keys)
        else:
            result = engine_settings(entry, config_path)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    values = result["values"]
    if as_json:
        click.echo(json.dumps({"engine_id": engine_id, "values": values,
                               "config_keys": result["config_keys"]},
                              indent=2, default=str))
        return
    click.echo(f"Engine settings: {engine_id} ({config_path})")
    for key in result["config_keys"]:
        value = values.get(key)
        rendered = (json.dumps(value, default=str) if isinstance(
            value, (list, dict)) or value is None else
            ("true" if value is True else "false" if value is False else str(value)))
        click.echo(f"  {key}={rendered}")


def register_cli(cli_group: Any) -> None:
    """Register engine commands onto a Click group."""
    cli_group.add_command(engine_group)
