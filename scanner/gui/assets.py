"""Static asset locations for the locally bundled GUI."""

from __future__ import annotations

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
THEME_DIR = BASE_DIR / "themes"


def read_static(name: str) -> str:
    return (STATIC_DIR / name).read_text(encoding="utf-8")


def theme(name: str) -> str:
    safe = name if name in ("dark", "light") else "dark"
    return (THEME_DIR / f"{safe}.css").read_text(encoding="utf-8")