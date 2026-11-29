from __future__ import annotations

TECH_SIGNATURES = {
    "jquery": ("javascript", r"jquery"),
    "react": ("javascript", r"react"),
    "vue": ("javascript", r"vue"),
    "angular": ("javascript", r"angular"),
    "bootstrap": ("css", r"bootstrap"),
    "cloudflare": ("cdn", r"cloudflare"),
    "nginx": ("server", r"nginx"),
    "apache": ("server", r"apache"),
    "iis": ("server", r"microsoft-iis"),
}


def detect_technologies(headers: dict | None, body: str = "") -> list[dict]:
    blob = " ".join(f"{k}: {v}" for k, v in (headers or {}).items()).lower()
    blob += " " + (body or "")[:20000].lower()
    out = []
    for name, (category, pattern) in TECH_SIGNATURES.items():
        if pattern in blob:
            out.append({"name": name, "category": category,
                        "version": "", "source": "crawler",
                        "confidence": 0.5})
    return out