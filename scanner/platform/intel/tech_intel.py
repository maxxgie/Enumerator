"""Technology intelligence: signature DB, version extraction, confidence."""

from __future__ import annotations

import re

from ..intel.intelligence import detect_technologies


def _version(text: str, patterns: tuple[str, ...]) -> str:
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            return m.group(1)
    return ""


VERSION_PATTERNS = {
    "React": (r"react[^\d]{0,20}(\d+\.\d+\.\d+)",),
    "Angular": (r"ng-version=\"([^\"]+)\"",),
    "Vue": (r"vue[^\d]{0,20}(\d+\.\d+\.\d+)",),
    "jQuery": (r"jquery[^\d]{0,20}(\d+\.\d+\.\d+)",),
    "Bootstrap": (r"bootstrap[^\d]{0,20}(\d+\.\d+\.\d+)",),
    "Node.js": (r"node\.js[^\d]{0,10}(\d+\.\d+\.\d+)",),
    "PHP": (r"php/(\d+\.\d+\.\d+)",),
    "Nginx": (r"nginx/(\d+\.\d+\.\d+)",),
    "Apache": (r"apache/(\d+\.\d+\.\d+)",),
    "IIS": (r"microsoft-iis/(\d+\.\d+)",),
}


def detect(headers: dict | None, body: str = "", db=None) -> list[dict]:
    hits = detect_technologies(headers, body)
    if db is not None:
        blob = " ".join(f"{k}: {v}" for k, v in (headers or {}).items()).lower()
        blob += "\n" + (body or "")[:20000].lower()
        for sig in db.list_tech_signatures():
            if re.search(sig["pattern"], blob, re.IGNORECASE):
                hits.append({"name": sig["name"], "category": sig["category"],
                             "method": "db_signature",
                             "confidence": 60 + min(sig["risk"], 30)})
    blob = " ".join(f"{k}: {v}" for k, v in (headers or {}).items()) + "\n" + (body or "")[:20000]
    for h in hits:
        h["version"] = _version(blob, VERSION_PATTERNS.get(h["name"], ()))
    return hits