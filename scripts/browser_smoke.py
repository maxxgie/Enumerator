"""Real Playwright browser smoke test.

Loads a data: URL through the project's PlaywrightDriver (real Chromium) and
asserts the driver returns the rendered content. Skips cleanly (exit 2) if the
browser binary is not installed. Offline: uses a data: URL, no network.

Usage:
    python scripts/browser_smoke.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.platform.ops.browser_automation import PlaywrightDriver  # noqa: E402

HTML = ("data:text/html,<html><body><h1 id=t>smoke-ok</h1>"
        "<script>document.title='pw';</script></body></html>")


def main() -> int:
    try:
        driver = PlaywrightDriver()
    except Exception as exc:  # noqa: BLE001
        print(f"SKIP: browser not available ({exc})")
        return 2
    try:
        out = driver.navigate(HTML)
        body = out.get("body", "")
        title = driver._page.title()
        ok = "smoke-ok" in body and title == "pw"
        print(f"title={title!r} has_marker={'smoke-ok' in body}")
        print("OK" if ok else "FAIL")
        return 0 if ok else 1
    finally:
        driver.close()


if __name__ == "__main__":
    sys.exit(main())