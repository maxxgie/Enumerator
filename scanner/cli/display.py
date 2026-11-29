"""Rich display helpers for the interactive console."""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


def banner(title: str = "TARGET INTELLIGENCE PLATFORM") -> None:
    console.print(Panel.fit(
        f"[bold cyan]{title}[/bold cyan]\n"
        "[dim]Unified security operations console[/dim]",
        border_style="cyan"))


def section(title: str) -> None:
    console.print()
    console.print(Panel.fit(f"[bold]{title}[/bold]", border_style="blue"))


def success(message: str) -> None:
    console.print(f"[green][+][/green] {message}")


def error(message: str) -> None:
    console.print(f"[red][!][/red] {message}")


def warn(message: str) -> None:
    console.print(f"[yellow][*][/yellow] {message}")


def info(message: str) -> None:
    console.print(f"[cyan][i][/cyan] {message}")


def table(title: str, columns: list[str], rows: list[list[Any]]) -> None:
    if not rows:
        console.print(f"[dim]{title}: no rows[/dim]")
        return
    t = Table(title=title, show_lines=False)
    for col in columns:
        t.add_column(col, overflow="fold")
    for row in rows:
        t.add_row(*[str(v) for v in row])
    console.print(t)


def kv(values: dict[str, Any]) -> None:
    t = Table(show_header=False, box=None)
    t.add_column("key", style="cyan")
    t.add_column("value", overflow="fold")
    for key, value in values.items():
        t.add_row(str(key), str(value))
    console.print(t)