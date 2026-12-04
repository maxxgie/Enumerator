from __future__ import annotations

from ..crawl.canonical import has_query, is_admin, is_api, is_static


def priority_for(url: str, depth: int = 0, has_params: bool = False) -> int:
    if is_admin(url):
        score = 10
    elif has_params or has_query(url):
        score = 20
    elif is_api(url):
        score = 25
    else:
        score = 40
    if is_static(url):
        score = 90
    return max(0, score + depth * 5)