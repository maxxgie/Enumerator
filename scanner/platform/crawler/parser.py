from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin


@dataclass
class HTMLFacts:
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    params: list[dict] = field(default_factory=list)


class _FactsParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.facts = HTMLFacts()
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()
        if tag == "a" and values.get("href"):
            self.facts.links.append(values["href"])
        elif tag == "script" and values.get("src"):
            self.facts.scripts.append(values["src"])
        elif tag == "form":
            self._form = {
                "action": values.get("action", ""),
                "method": (values.get("method") or "GET").upper(),
                "fields": [],
            }
            self.facts.forms.append(self._form)
        elif tag in ("input", "select", "textarea") and self._form is not None:
            name = values.get("name", "")
            if name:
                field_type = values.get("type", "text") if tag == "input" else tag
                self._form["fields"].append({
                    "name": name,
                    "type": field_type,
                    "value": values.get("value", ""),
                })
                self.facts.params.append({
                    "name": name,
                    "location": "hidden" if field_type.lower() == "hidden"
                    else ("body" if self._form["method"] == "POST" else "query"),
                    "value": values.get("value", ""),
                })

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._form = None


def parse_html(body: str, base_url: str = "") -> HTMLFacts:
    parser = _FactsParser()
    parser.feed(body or "")
    parser.close()
    if base_url:
        parser.facts.links = [urljoin(base_url, x) for x in parser.facts.links]
        parser.facts.scripts = [urljoin(base_url, x) for x in parser.facts.scripts]
        for form in parser.facts.forms:
            form["action"] = urljoin(base_url, form.get("action", ""))
    return parser.facts