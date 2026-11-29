"""Engagement creation and selection for the interactive console."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ..core.config import Config, export_config, load_config, validate_config
from ..core.db import Database
from . import display
from .prompts import ask, ask_domains


@dataclass
class Engagement:
    name: str
    slug: str
    program_id: int
    db_path: str
    config_path: str
    report_dir: str
    roots: list[str]
    asset_namespace: str

    @property
    def config(self) -> Config:
        return load_config(self.config_path)


def slugify(value: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9._-]+", "-", value.strip().lower())
    return value.strip("-._") or "engagement"


def normalize_root(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0]
    return value


def validate_root(value: str) -> str:
    root = normalize_root(value)
    if not root or " " in root or "." not in root:
        raise ValueError(f"invalid target root: {value!r}")
    return root


def _config_paths(engagement: Engagement) -> tuple[Path, Path]:
    return Path(engagement.config_path), Path(engagement.db_path)


def create_engagement(roots: list[str], *, base_dir: str | Path = "workspaces",
                      config_template: str | Path = "scanner/config.yaml",
                      config_path: str | Path | None = None,
                      db_path: str | Path | None = None,
                      name: str | None = None,
                      rate_limit: float = 10.0,
                      concurrency: int = 25) -> Engagement:
    """Create an isolated engagement workspace, program, scope, and config."""
    clean_roots = [validate_root(r) for r in roots if r and r.strip()]
    if not clean_roots:
        raise ValueError("at least one target root is required")

    slug = slugify(name or clean_roots[0])
    workspace = Path(base_dir) / slug
    report_dir = workspace / "reports"
    log_dir = workspace / "logs"
    for directory in (workspace, report_dir, log_dir):
        directory.mkdir(parents=True, exist_ok=True)

    db_file = Path(db_path) if db_path else workspace / "scanner.db"
    cfg_file = Path(config_path) if config_path else Path("scanner/configs") / f"{slug}.yaml"
    db_file.parent.mkdir(parents=True, exist_ok=True)
    cfg_file.parent.mkdir(parents=True, exist_ok=True)

    database = Database(str(db_file))
    program_name = name or clean_roots[0]
    program_id = database.create_program(
        program_name, platform="private",
        notes=f"interactive engagement {slug}; asset namespace {slug}")
    for root in clean_roots:
        target_type = "wildcard" if root.startswith("*.") else "domain"
        database.add_scope_rule(program_id, "allow", target_type, root,
                                source="interactive")
    database.close()

    data = load_config(config_template).model_dump()
    settings = data.setdefault("settings", {})
    settings.update({
        "report_dir": str(report_dir),
        "audit_log": str(log_dir / "audit.jsonl"),
        "require_authorization": True,
        "rate_limit_global": rate_limit,
        "rate_limit_per_host": min(rate_limit, 5.0),
        "concurrency": concurrency,
        "recon_mode": "passive",
        "recon_port_scan": False,
        "crawl_max_pages": 50,
    })
    data["scope"] = {"allow": clean_roots, "exclude": []}
    data["authorization"] = {
        "program": slug,
        "roots": clean_roots,
        "actions": ["scan", "ports"],
        "expires": None,
        "max_depth": 5,
    }
    export_config(validate_config(data), cfg_file)

    return Engagement(
        name=program_name, slug=slug, program_id=program_id,
        db_path=str(db_file), config_path=str(cfg_file),
        report_dir=str(report_dir), roots=clean_roots,
        asset_namespace=slug)


def load_engagement(config_path: str | Path,
                    db_path: str | Path | None = None) -> Engagement:
    cfg_file = Path(config_path)
    cfg = load_config(cfg_file)
    slug = cfg_file.stem
    workspace = Path("workspaces") / slug
    db_file = Path(db_path) if db_path else workspace / "scanner.db"
    database = Database(str(db_file))
    programs = [p for p in database.list_programs() if p["name"] == slug]
    if not programs:
        programs = database.list_programs()
    if not programs:
        database.close()
        raise ValueError(f"no program found for engagement {slug!r}")
    program_id = programs[0]["id"]
    rules = database.list_scope_rules(program_id)
    database.close()
    roots = [r["value"] for r in rules
             if (r.get("kind") or "allow").lower() == "allow"
             and (r.get("target_type") or "domain").lower()
             in ("domain", "wildcard")]
    if not roots:
        roots = list(cfg.scope.allow)
    return Engagement(
        name=slug, slug=slug, program_id=program_id,
        db_path=str(db_file), config_path=str(cfg_file),
        report_dir=str(Path(cfg.settings.report_dir)), roots=roots,
        asset_namespace=slug)


def select_engagement(input_func=input) -> Engagement:
    configs = sorted(Path("scanner/configs").glob("*.yaml"))
    if not configs:
        return create_from_prompt(input_func)
    labels = [p.stem for p in configs]
    labels.append("Create new engagement")
    choice = ask("select engagement", "Create new engagement", input_func)
    if choice not in labels:
        choice = "Create new engagement"
    if choice == "Create new engagement":
        return create_from_prompt(input_func)
    return load_engagement(configs[labels.index(choice)])


def create_from_prompt(input_func=input) -> Engagement:
    display.section("Engagement / Target Setup")
    roots = ask_domains(input_func)
    if not roots:
        raise ValueError("no target roots entered")
    name = ask("engagement name", roots[0], input_func)
    eng = create_engagement(roots, name=name)
    display.success(
        f"engagement {eng.slug!r} ready: program={eng.program_id}, "
        f"db={eng.db_path}, config={eng.config_path}")
    return eng