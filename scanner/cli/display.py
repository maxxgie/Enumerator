"""Rich display helpers for the interactive console."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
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


def panel(title: str, body: str, border: str = "blue") -> None:
    console.print(Panel(body, title=f"[bold]{title}[/bold]", border_style=border))


@contextmanager
def status(message: str):
    """Context manager that shows a transient spinner while work runs."""
    with console.status(f"[cyan]{message}[/cyan]", spinner="dots"):
        yield


@contextmanager
def activity(module: str, *, total: int | None = None,
             enabled: bool | None = None):
    """Context manager yielding an animated :class:`Activity` display.

    Falls back to plain start/finish lines on CI / non-TTY terminals. All
    statistics are supplied by the caller from the running process.
    """
    from .activity import Activity
    with Activity(module, total=total, enabled=enabled) as act:
        yield act


@contextmanager
def progress(title: str, total: int):
    """Context manager yielding a Rich progress with a single task.

    Usage::

        with progress("modules", len(mods)) as (bar, advance):
            advance("recon")
    """
    bar = Progress(
        SpinnerColumn(),
        TextColumn("[bold]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    )
    with bar:
        task = bar.add_task(title, total=max(total, 1))

        def advance(label: str = "") -> None:
            if label:
                bar.update(task, description=label)
            bar.advance(task)

        yield bar, advance