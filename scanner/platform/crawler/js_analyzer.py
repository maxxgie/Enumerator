from __future__ import annotations

import hashlib

from ..crawler.extractor import extract_js_endpoints
from ..crawler.models import JSFacts
from ..recon.web_intel import LIB_RE, SECRET_PATTERNS


def analyze_js(url: str, body: str) -> JSFacts:
    body = body or ""
    secrets = []
    for kind, pattern in SECRET_PATTERNS.items():
        match = pattern.search(body)
        if match:
            raw = match.group(0)
            secrets.append({
                "kind": kind,
                "hash": hashlib.sha256(raw.encode()).hexdigest(),
                "preview": raw[:6] + "***",
            })
    libraries = sorted({
        f"{m.group(1)}@{m.group(2)}" if m.group(2) else m.group(1)
        for m in LIB_RE.finditer(body)
    })
    return JSFacts(
        url=url,
        sha256=hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest(),
        size=len(body),
        endpoints=extract_js_endpoints(body),
        secrets=secrets,
        libraries=libraries,
    )