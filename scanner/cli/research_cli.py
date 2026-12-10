"""Vulnerability-research CLI commands.

Defines new ``endpoint`` and ``research`` groups and attaches
``explain``/``validate`` to the existing ``findings`` group and
``chain`` to the existing ``attack-paths`` group (imported from
operations.py) so the established command surface is extended rather
than duplicated. Importing this module performs the attachment;
scanner/main.py imports it and registers the two new groups.
"""

from __future__ import annotations

import json

import click
from rich.console import Console

from ..core.db import Database
from ..platform.vuln import ResearchAssistant
from .operations import attack_paths, findings

console = Console()


def _database(path: str) -> Database:
    return Database(path)


def _emit(data: dict, as_json: bool, narrative: list[str] | None = None) -> None:
    if as_json:
        click.echo(json.dumps(data, indent=2, default=str))
        return
    for line in narrative or []:
        console.print(line)
    if not narrative:
        console.print(json.dumps(data, indent=2, default=str))


def _assistant(database: Database, program_id: int) -> ResearchAssistant:
    return ResearchAssistant.for_program(database, program_id)


@click.group()
def endpoint() -> None:
    """Endpoint application understanding and security reasoning."""


@endpoint.command("profile")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--url", required=True)
@click.option("--method", default="GET")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def endpoint_profile(program_id: int, url: str, method: str, db: str,
                     as_json: bool) -> None:
    """Classify one endpoint and persist its profile."""
    from ..platform.vuln import ApplicationUnderstandingEngine
    database = _database(db)
    try:
        engine = ApplicationUnderstandingEngine.for_program(
            database, program_id)
        profile = engine.profile_for_url(url, method=method)
        narrative = [
            f"{method.upper()} {url}",
            "Classifications: " + ", ".join(
                profile.get("classifications") or []) or "none",
            (f"Risk: {profile.get('risk')} "
            f"(confidence {profile.get('confidence')})"),
            (f"Auth required: {profile.get('auth_required')}; "
            f"authorization expected: "
            f"{'yes' if profile.get('authorization_expected') else 'no'}; "
            f"sensitive data: {profile.get('sensitive_data')}"),
            "Returns: " + (profile.get("returns_hint") or "unknown"),
        ]
        for item in profile.get("rationale") or []:
            narrative.append("- " + item)
        _emit(profile, as_json, narrative)
    finally:
        database.close()


@endpoint.command("reasoning")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--url", required=True)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def endpoint_reasoning(program_id: int, url: str, db: str,
                       as_json: bool) -> None:
    """Explain an endpoint: hypotheses, planned tests, mutations."""
    database = _database(db)
    try:
        out = _assistant(database, program_id).explain_endpoint(url)
        _emit(out, as_json, out.get("narrative"))
    finally:
        database.close()


@click.group()
def research() -> None:
    """Vulnerability research: hypotheses, plans, mutations, learning."""


@research.command("build")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_build(program_id: int, db: str, as_json: bool) -> None:
    """Build profiles/hypotheses/recommendations from stored data."""
    database = _database(db)
    try:
        out = _assistant(database, program_id).build_all()
        narrative = [
            f"Profiles built: {out.get('profiles_built')}",
            f"Hypotheses persisted: {out.get('hypotheses')}",
            f"Recommendations recorded: {out.get('recommendations')}",
            f"By risk: {out.get('by_risk')}",
        ]
        if out.get("auth_gaps"):
            narrative.append("Auth gaps: " + "; ".join(
                str(g) for g in out["auth_gaps"][:10]))
        _emit(out, as_json, narrative)
    finally:
        database.close()


@research.command("recommendations")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--status", default="open")
@click.option("--limit", type=int, default=100)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_recommendations(program_id: int, status: str, limit: int,
                             db: str, as_json: bool) -> None:
    """List prioritised research recommendations."""
    database = _database(db)
    try:
        rows = database.list_recommendations(program_id, status=status,
                                             limit=limit)
        narrative = [
            f"[{r['priority']}] ({r['subject_kind']}) {r['subject_ref']}"
            f" -> {r['recommendation']}" for r in rows
        ] or ["No recommendations recorded (run `research build` first)."]
        _emit({"recommendations": rows}, as_json, narrative)
    finally:
        database.close()


@research.command("hypotheses")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--status", default=None)
@click.option("--url", default=None)
@click.option("--category", default=None)
@click.option("--limit", type=int, default=100)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_hypotheses(program_id: int, status: str | None,
                        url: str | None, category: str | None, limit: int,
                        db: str, as_json: bool) -> None:
    """List persisted security hypotheses."""
    database = _database(db)
    try:
        rows = database.list_hypotheses(program_id, status=status, url=url,
                                        category=category, limit=limit)
        narrative = [
            f"[{r['priority']}] {r['category']} @ {r['url']}: "
            f"{r['statement']}" for r in rows
        ] or ["No hypotheses recorded (run `research build` first)."]
        _emit({"hypotheses": rows}, as_json, narrative)
    finally:
        database.close()


@research.command("plan")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--url", default=None,
              help="Endpoint URL; omit to plan stored profiles")
@click.option("--limit", type=int, default=50)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_plan(program_id: int, url: str | None, limit: int, db: str,
                  as_json: bool) -> None:
    """Show the dynamic test plan mapped to existing engines."""
    from ..platform.vuln import TestPlanner
    database = _database(db)
    try:
        assistant = _assistant(database, program_id)
        if url:
            out = assistant.explain_endpoint(url)
            plan = out.get("plan") or {"url": url, "steps": []}
            narrative = list(out.get("narrative") or [])
            for step in plan.get("steps") or []:
                narrative.append(
                    f"[{step['priority']}] {step['step']} via "
                    f"{step['engine']}:{step['kind']}"
                    + (" (authorized)" if step["authorized_required"]
                       else ""))
            _emit({"plan": plan, "hypotheses": out.get("hypotheses")},
                  as_json, narrative)
            return
        profiles = database.list_endpoint_profiles(program_id,
                                                   limit=limit)
        if not profiles:
            _emit({"plans": []}, as_json,
                  ["No endpoint profiles stored (run `research build`)."])
            return
        plans = TestPlanner().plan_for_profiles(
            profiles, adjustments=assistant.adjustments())
        narrative = []
        for plan in plans:
            narrative.append(
                f"{plan.get('method')} {plan.get('url')} "
                f"({', '.join(plan.get('classifications') or [])})")
            for step in plan["steps"][:5]:
                narrative.append(
                    f"  [{step['priority']}] {step['step']} via "
                    f"{step['engine']}:{step['kind']}")
        _emit({"plans": plans}, as_json, narrative)
    finally:
        database.close()


@research.command("mutations")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--url", default=None)
@click.option("--behavior",
              type=click.Choice(["all", "changed", "unchanged"]),
              default="all")
@click.option("--limit", type=int, default=100)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_mutations(program_id: int, url: str | None, behavior: str,
                       limit: int, db: str, as_json: bool) -> None:
    """List recorded request mutations and their differential outcomes."""
    database = _database(db)
    try:
        changed_arg = {"all": None, "changed": True,
                       "unchanged": False}[behavior]
        rows = database.list_mutations(program_id, url=url,
                                       behavior_changed=changed_arg,
                                       limit=limit)
        narrative = [
            f"#{r['id']} {r['kind']} @ {r['url']}: "
            f"{r['description']} "
            f"(behavior_changed={r['behavior_changed']})" for r in rows
        ] or ["No mutations recorded."]
        _emit({"mutations": rows}, as_json, narrative)
    finally:
        database.close()


@research.command("auth")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_auth(program_id: int, db: str, as_json: bool) -> None:
    """Authentication-surface reasoning across discovered endpoints."""
    database = _database(db)
    try:
        out = _assistant(database, program_id).auth_reasoning()
        narrative = []
        for key in ("login_endpoints", "registration_endpoints",
                    "password_reset_endpoints", "logout_endpoints"):
            vals = out.get(key) or []
            if vals:
                narrative.append(f"{key}: " + ", ".join(
                    str(v) for v in vals[:5]))
        if out.get("gaps"):
            narrative.append("Gaps: " + "; ".join(
                str(g) for g in out["gaps"]))
        _emit(out, as_json, narrative or ["No authentication observations."])
    finally:
        database.close()


@research.command("learn")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--subject", required=True,
              help="Hypothesis category or vulnerability class")
@click.option("--outcome", required=True,
              help="e.g. confirmed, denied, false-positive")
@click.option("--delta", type=int, default=0)
@click.option("--detail", default="")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_learn(program_id: int, subject: str, outcome: str, delta: int,
                   detail: str, db: str, as_json: bool) -> None:
    """Record a validated research outcome for future prioritisation."""
    database = _database(db)
    try:
        assistant = _assistant(database, program_id)
        record_id = assistant.record_outcome(subject, outcome, delta,
                                             detail)
        adjustments = assistant.adjustments()
        narrative = [
            (f"Recorded learning #{record_id} for '{subject}': "
            f"{outcome} ({delta:+d})"),
            (f"Current adjustment for '{subject}': "
            f"{adjustments.get(subject, 0):+d} (clamped)"),
        ]
        _emit({"id": record_id, "subject": subject, "outcome": outcome,
               "delta": delta, "adjustments": adjustments},
              as_json, narrative)
    finally:
        database.close()


# -- attached to the existing findings group ------------------------------

@findings.command("explain")
@click.argument("finding_id", type=int)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def findings_explain(finding_id: int, db: str, as_json: bool) -> None:
    """Explain a finding: confidence factors, evidence, next steps."""
    database = _database(db)
    try:
        finding = database.get_finding(finding_id)
        if finding is None:
            raise click.ClickException(f"finding {finding_id} not found")
        pid = int(finding.get("program_id") or 0)
        out = _assistant(database, pid).explain_finding(finding_id)
        _emit(out, as_json, out.get("narrative"))
    finally:
        database.close()


@findings.command("validate")
@click.argument("finding_id", type=int)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def findings_validate(finding_id: int, db: str, as_json: bool) -> None:
    """Validate a finding against evidence/oracle requirements."""
    database = _database(db)
    try:
        finding = database.get_finding(finding_id)
        if finding is None:
            raise click.ClickException(f"finding {finding_id} not found")
        pid = int(finding.get("program_id") or 0)
        out = _assistant(database, pid).validate_finding(finding_id)
        narrative = [
            f"Finding #{finding_id} verdict: {out['verdict']}",
            "Checks: " + ", ".join(
                f"{k}={'yes' if v else 'no'}" for k, v
                in (out.get("checks") or {}).items()),
        ]
        if out.get("assessment"):
            narrative.append(
                f"Confidence {out['assessment']['score']}/100 "
                f"({out['assessment']['label']})")
        _emit(out, as_json, narrative)
    finally:
        database.close()


# -- attached to the existing attack-paths group --------------------------

@attack_paths.command("chain")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--finding", "finding_id", type=int, default=None)
@click.option("--url", default=None)
@click.option("--name", default=None)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def attack_paths_chain(program_id: int, finding_id: int | None,
                       url: str | None, name: str | None, db: str,
                       as_json: bool) -> None:
    """Build a research attack chain (asset->endpoint->...->finding)."""
    database = _database(db)
    try:
        out = _assistant(database, program_id).build_attack_chain(
            finding_id=finding_id, url=url, name=name or "")
        narrative = [
            (f"Attack chain #{out['path_id']}: {out['name']} "
            f"(score {out['score']})"),
        ]
        for node in out.get("nodes") or []:
            narrative.append(
                f"  [{node.get('order')}] {node.get('node_type')}: "
                f"{node.get('label')}")
        _emit(out, as_json, narrative)
    finally:
        database.close()


__all__ = ["endpoint", "research"]
