from __future__ import annotations

from dataclasses import dataclass, field

from ...core.db import Endpoint, JsFile, Parameter, TechHit, WebUrl  # noqa: F401

WebURL = WebUrl
JavaScriptFile = JsFile
TechnologyHit = TechHit


@dataclass
class DiscoveredURL:
    url: str
    depth: int = 0
    source: str = "seed"
    priority: int = 50
    status: int = 0
    error: str = ""


@dataclass
class JSFacts:
    url: str
    sha256: str = ""
    size: int = 0
    endpoints: list[str] = field(default_factory=list)
    secrets: list[dict] = field(default_factory=list)
    libraries: list[str] = field(default_factory=list)


@dataclass
class CrawlStats:
    pages: int = 0
    urls: int = 0
    params: int = 0
    forms: int = 0
    js_files: int = 0
    endpoints: int = 0
    technologies: int = 0

    def as_dict(self) -> dict:
        return {
            "pages": self.pages,
            "urls": self.urls,
            "params": self.params,
            "forms": self.forms,
            "js_files": self.js_files,
            "endpoints": self.endpoints,
            "technologies": self.technologies,
        }