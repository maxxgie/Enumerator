"""Discovery and management helpers for the operator console.

Provides an engagement/program/target/scope browser and a small recent
engagement memory. All operations delegate to existing ``Database`` methods
(``list_programs``, ``list_targets``, ``list_scope_rules``,
``add_scope_rule``, ``remove_scope_rule``, ``set_program_status``); nothing
here re-implements scanning or persistence.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..core.db import Database
from . import display
from .engagement import Engagement, load_engagement, select_engagement

_RECENT_FILE = Path("workspaces") / ".recent.json"


def list_engagements() -> list[str]:
    configs = sorted(Path("scanner/configs").glob("*.yaml"))
    return [p.stem for p in configs]


def recent_engagements(limit: int = 10) -> list[str]:
    if not _RECENT_FILE.exists():
        return []
    try:
        data = json.loads(_RECENT_FILE.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return []
    return [s for s in data if isinstance(s, str)][:limit]


def remember_engagement(slug: str, limit: int = 20) -> None:
    items = [s for s in recent_engagements(limit + 5) if s != slug]
    items.insert(0, slug)
    _RECENT_FILE.parent.mkdir(parents=True, exist_ok=True)
    _RECENT_FILE.write_text(json.dumps(items[:limit]), encoding="utf-8")


def choose_engagement(input_func=input) -> Engagement:
    """Select an engagement preferring recent ones, then all configs."""
    recent = recent_engagements()
    configs = list_engagements()
    ordered = recent + [c for c in configs if c not in recent]
    if not ordered:
        return select_engagement(input_func)
    labels = ordered + ["Create new engagement"]
    display.table("Engagements", ["slug", "recent"],
                  [[s, "yes" if s in recent else ""] for s in ordered])
    choice = display_input("select engagement", labels[0], labels, input_func)
    if choice == "Create new engagement":
        eng = select_engagement(input_func)
    else:
        eng = load_engagement(Path("scanner/configs") / f"{choice}.yaml")
    remember_engagement(eng.slug)
    return eng


def display_input(label: str, default: str, choices: list[str],
                  input_func=input) -> str:
    from .prompts import ask

    while True:
        value = ask(f"{label} ({'/'.join(choices)})", default, input_func)
        if value in choices:
            return value
        display.error(f"choose one of: {', '.join(choices)}")


def browse_programs(db: Database) -> list[dict]:
    rows = db.list_programs()
    display.table("Programs", ["id", "name", "platform", "status"],
                  [[r["id"], r["name"], r["platform"], r["status"]]
                   for r in rows])
    return rows


def browse_targets(db: Database, program_id: int) -> list[dict]:
    rows = db.list_targets(program_id)
    display.table("Targets", ["type", "value", "criticality"],
                  [[r.get("type"), r.get("value"), r.get("criticality")]
                   for r in rows])
    return rows


def show_scope(db: Database, program_id: int) -> list[dict]:
    rules = db.list_scope_rules(program_id)
    display.table("Scope rules", ["id", "kind", "type", "value", "source"],
                  [[r["id"], r["kind"], r["target_type"], r["value"],
                    r.get("source")] for r in rules])
    return rules


def add_scope(db: Database, program_id: int, kind: str, target_type: str,
              value: str) -> int:
    rule_id = db.add_scope_rule(program_id, kind, target_type, value,
                                source="operator")
    display.success(f"scope rule {rule_id} added: {kind} {value}")
    return rule_id


def remove_scope(db: Database, program_id: int, rule_id: int) -> bool:
    ok = db.remove_scope_rule(program_id, rule_id, actor="operator")
    if ok:
        display.success(f"scope rule {rule_id} removed")
    else:
        display.error(f"scope rule {rule_id} not found")
    return ok


def set_status(db: Database, program_id: int, status: str) -> dict | None:
    out = db.set_program_status(program_id, status, actor="operator")
    if out:
        display.success(f"program {program_id} -> {status}")
    return out