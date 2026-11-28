"""Offline detection smoke test — no network, no third-party targets.

Runs the real Verifier + FingerprintDB against an in-memory transport that
emulates unclaimed third-party services, proving the detection path works.
"""

from __future__ import annotations

import asyncio
import sys
import tempfile
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.verify.fingerprints import FingerprintDB
from scanner.verify.verifier import Verifier

ROUTES = [
    ("github.io", 404, "There isn't a GitHub Pages site here"),
    ("s3.amazonaws.com", 404, "<Error><Code>NoSuchBucket</Code></Error>"),
    ("herokudns.com", 404, "No such app"),
    ("myshopify.com", 404, "Sorry, this shop is currently unavailable"),
    ("vercel.app", 404, "The deployment could not be found"),
]


def handler(request: httpx.Request) -> httpx.Response:
    host = request.url.host
    for suffix, status, body in ROUTES:
        if host.endswith(suffix):
            return httpx.Response(status, text=body)
    return httpx.Response(200, text="OK")


class Audit:
    def write(self, *_a, **_k):
        return None


async def main() -> int:
    cfg = {"settings": {"report_dir": tempfile.mkdtemp(), "concurrency": 5,
                        "verify_http_fallback": True}}
    fpdb = FingerprintDB.from_yaml("scanner/config.yaml")
    v = Verifier(cfg, fpdb, Audit(), transport=httpx.MockTransport(handler))
    hosts = ["a.github.io", "b.s3.amazonaws.com", "c.herokudns.com",
             "d.myshopify.com", "e.vercel.app", "ok.example.com"]
    records = [{"host": h, "cname_chain": [h], "final_target": h} for h in hosts]
    results = await v.run(records)
    confirmed = 0
    for r in results:
        print(f"{r['subdomain']:24} {r['status']:24} {r.get('matched_service')}")
        confirmed += r["status"] == "vulnerable"
    print(f"\nconfirmed={confirmed}/{len(results)} (expected 5)")
    return 0 if confirmed == 5 else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))