"""Operator catalog of workflow modules and security checks.

The catalog is derived from the real registries used by the engine
(:data:`scanner.workflow.workflows.MODULES` and the security-check registry
persisted in the database). It performs no scanning and invents no data; it
only describes and selects capabilities that already exist.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..core.db import Database


@dataclass
class ModuleCard:
    name: str
    description: str
    dependencies: list[str] = field(default_factory=list)
    kind: str = "workflow"

    @property
    def label(self) -> str:
        return f"{self.name} ({self.kind})"


@dataclass
class Preset:
    name: str
    description: str
    modules: list[str]


PRESETS: list[Preset] = [
    Preset("quick", "Recon + takeover verification + report.",
           ["recon", "takeover", "report"]),
    Preset("recon-only", "Reconnaissance and asset collection only.",
           ["recon"]),
    Preset("assets-only", "Asset inventory and network mapping only.",
           ["assets", "network"]),
    Preset("crawl-only", "Crawl and map web endpoints.",
           ["crawl"]),
    Preset("web-app", "Recon, crawl, web content, and security checks.",
           ["recon", "crawl", "web", "security", "report"]),
    Preset("api-app", "Recon, crawl, API discovery, access map, and HTTP/JS analysis.",
           ["recon", "crawl", "api", "access", "http", "js", "report"]),
    Preset("http-js", "HTTP probing and JavaScript analysis.",
           ["http", "js", "report"]),
    Preset("vuln-validate", "Vulnerability checks with validation.",
           ["vuln", "validate", "report"]),
    Preset("report-only", "Regenerate reports from existing findings.",
           ["report"]),
    Preset("full", "Every workflow module in dependency order.",
           ["recon", "crawl", "api", "access", "http", "js", "network", "email",
            "web", "intelligence", "takeover", "security", "parameters",
             "research", "deep_assessment", "source_assessment",
             "role_matrix", "execute_plans", "browser", "api_drift",
            "passive", "cloud", "auth", "active_confirm", "validate",
            "monitoring", "revalidate", "distributed", "archival",
            "diff_report", "sla", "report"]),
]


def workflow_cards() -> list[ModuleCard]:
    """Return workflow module cards from the live module registry."""
    from ..workflow.workflows import MODULES

    return [ModuleCard(m.name, m.description, list(m.dependencies), "workflow")
            for m in MODULES]


def security_cards(db: Database) -> list[ModuleCard]:
    """Return security-check cards from the database registry.

    The registry is populated by the security engine. When the engine has not
    registered any checks yet the list is empty; callers fall back to the
    static :data:`scanner.workflow.workflows.SECURITY_CHECKS` names.
    """
    cards: list[ModuleCard] = []
    for row in db.list_security_checks():
        cards.append(ModuleCard(
            row["name"], row.get("description") or "security check",
            list(row.get("dependencies") or []), "security"))
    return cards


def all_cards(db: Database | None = None) -> list[ModuleCard]:
    cards = workflow_cards()
    if db is not None:
        cards.extend(security_cards(db))
    return cards


def find_card(name: str, db: Database | None = None) -> ModuleCard | None:
    for card in all_cards(db):
        if card.name == name:
            return card
    return None


def preset(name: str) -> Preset | None:
    for p in PRESETS:
        if p.name == name:
            return p
    return None


def expand(selected: list[str], db: Database | None = None) -> list[str]:
    """Expand a selection to include dependencies, preserving first-seen order.

    Unknown names are kept as-is so the engine can report them; dependency
    expansion only applies to known cards.
    """
    cards = {c.name: c for c in all_cards(db)}
    ordered: list[str] = []
    seen: set[str] = set()

    def visit(name: str) -> None:
        if name in seen:
            return
        seen.add(name)
        card = cards.get(name)
        if card:
            for dep in card.dependencies:
                visit(dep)
        ordered.append(name)

    for name in selected:
        visit(name)
    return ordered