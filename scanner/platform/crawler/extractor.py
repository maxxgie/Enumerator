from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

from ..recon.web_intel import JS_ENDPOINT_RE

PARAM_RE = re.compile(r"""["'`]([?&])([^"'`\s=]+)=([^"'`\s]*)["'`]""")


def extract_query_params(url: str) -> dict[str, str]:
    return {k: (v[0] if v else "") for k, v in parse_qs(urlparse(url).query).items()}


def extract_js_endpoints(text: str) -> list[str]:
    return sorted(set(JS_ENDPOINT_RE.findall(text or "")))[:200]


def extract_inline_params(text: str) -> list[dict]:
    out: list[dict] = []
    for match in PARAM_RE.finditer(text or ""):
        out.append({"name": match.group(2), "value": match.group(3),
                    "location": "query"})
    return out


def extract_forms(body: str) -> list[dict]:
    from ..crawler.parser import parse_html
    return parse_html(body).forms