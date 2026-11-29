from __future__ import annotations

from xml.etree import ElementTree


def parse_sitemap(body: str) -> list[str]:
    try:
        root = ElementTree.fromstring(body or "")
    except ElementTree.ParseError:
        return []
    urls = []
    for node in root.iter():
        if node.tag.rsplit("}", 1)[-1].lower() != "loc":
            continue
        loc = (node.text or "").strip()
        if loc:
            urls.append(loc)
    return urls