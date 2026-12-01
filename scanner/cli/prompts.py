"""Prompt helpers with dependency injection for tests."""

from __future__ import annotations

import contextlib
from collections.abc import Callable

from .display import console, error


def ask(label: str, default: str = "", input_func: Callable[[], str] = input) -> str:
    suffix = f" [{default}]" if default else ""
    console.print(f"[cyan]{label}{suffix}:[/cyan] ", end="")
    with contextlib.suppress(Exception):
        console.file.flush()
    try:
        value = input_func().strip()
    except (EOFError, KeyboardInterrupt):
        return default
    return value or default


def ask_choice(label: str, choices: list[str], default: str | None = None,
               input_func: Callable[[], str] = input) -> str:
    default = default or choices[0]
    while True:
        value = ask(f"{label} ({'/'.join(choices)})", default, input_func)
        if value in choices:
            return value
        error(f"choose one of: {', '.join(choices)}")


def ask_domains(input_func: Callable[[], str] = input) -> list[str]:
    roots: list[str] = []
    while True:
        value = ask("target domain (blank to finish)", "", input_func)
        if not value:
            break
        roots.append(value)
    return roots


def confirm(label: str, default: bool = False,
            input_func: Callable[[], str] = input) -> bool:
    suffix = "Y/n" if default else "y/N"
    value = ask(f"{label} ({suffix})", "y" if default else "n", input_func).lower()
    return value in {"y", "yes"}