"""Screenshot evidence capture via Playwright (headless Chromium)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

try:
    from playwright.sync_api import sync_playwright
except Exception:
    sync_playwright: Any = None  # type: ignore[no-redef]


class Screenshotter:
    def __init__(self, report_dir: str | Path, timeout: float = 15.0):
        self.dir = Path(report_dir) / "screenshots"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout

    def available(self) -> bool:
        return sync_playwright is not None

    def capture(self, host: str) -> str | None:
        """Render https://host and save a PNG; return path or None on failure."""
        if not self.available():
            return None
        url = f"https://{host}/"
        out = self.dir / (host.replace(".", "_") + ".png")
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(ignore_https_errors=True)
                page.goto(url, timeout=int(self.timeout * 1000), wait_until="domcontentloaded")
                page.screenshot(path=str(out), full_page=True)
                browser.close()
            return str(out)
        except Exception:
            return None