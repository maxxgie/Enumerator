from __future__ import annotations

from urllib.parse import parse_qs, urlparse


def parse_parameters(url: str, body: str = "", forms: list | None = None) -> list[dict]:
    out = [{"name": k, "location": "query", "value": v[0] if v else ""}
           for k, v in parse_qs(urlparse(url).query).items()]
    for form in forms or []:
        method = (form.get("method") or "GET").upper()
        for field in form.get("fields") or []:
            name = field.get("name")
            if not name:
                continue
            field_type = (field.get("type") or "text").lower()
            location = "hidden" if field_type == "hidden" else (
                "body" if method == "POST" else "query")
            out.append({"name": name, "location": location,
                        "value": field.get("value", "")})
    return out