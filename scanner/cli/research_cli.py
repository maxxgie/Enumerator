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


@research.command("role-matrix")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--url", default=None, help="Single endpoint URL to test")
@click.option("--execute", is_flag=True,
              help="Actually send requests (default: print plan only)")
@click.option("--authorized", is_flag=True,
              help="Confirm execution is authorized for this target")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_role_matrix(program_id: int, url: str | None, execute: bool,
                         authorized: bool, db: str, as_json: bool) -> None:
    """Plan or run authenticated role-matrix differential tests."""
    from ..platform.vuln.role_matrix import RoleMatrixEngine

    database = _database(db)
    try:
        engine = RoleMatrixEngine.for_program(database, program_id)
        specs = [{"url": url, "auth_required": True}] if url else engine.specs_from_profiles()
        plan = engine.plan(specs)
        if not execute:
            narrative = [(f"Role-matrix plan: {plan['endpoints']} endpoints x "
                         f"{len(plan['identities'])} identities "
                         f"({plan['runs']} runs); nothing sent."),
                         "Re-run with --execute --authorized to run it."]
            _emit({"plan": plan, "executed": False}, as_json, narrative)
            return
        if not authorized:
            raise click.ClickException(
                "--execute requires --authorized")
        out = engine.run_matrix(specs)
        narrative = [(f"Role-matrix: tested {out['tested']} endpoints, "
                     f"{len(out['issues'])} issues {out['by_kind']}.")]
        for iss in out["issues"]:
            narrative.append(f"  [{iss['kind']}] {iss['url']} "
                             f"as {iss['identity']} ({iss['role']})")
        _emit({"plan": plan, "executed": True,
               "tested": out["tested"], "by_kind": out["by_kind"],
               "issues": out["issues"]}, as_json, narrative)
    finally:
        database.close()


@research.command("browser-crawl")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--url", "urls", multiple=True, required=True,
              help="Seed URL (repeatable)")
@click.option("--max-pages", type=int, default=25)
@click.option("--execute", is_flag=True,
              help="Actually launch the browser (default: plan only)")
@click.option("--authorized", is_flag=True,
              help="Confirm browser traffic is authorized for this target")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_browser_crawl(program_id: int, urls: tuple, max_pages: int,
                           execute: bool, authorized: bool, db: str,
                           as_json: bool) -> None:
    """Browser crawl with HAR capture; ingests endpoints for API testing."""
    from ..platform.ops.browser_crawl import BrowserCrawlEngine

    database = _database(db)
    try:
        if not execute:
            _emit({"seeds": list(urls), "executed": False}, as_json,
                  [(f"Browser-crawl plan: {len(urls)} seed(s), "
                   f"max {max_pages} pages; nothing launched."),
                   "Re-run with --execute --authorized to run it."])
            return
        if not authorized:
            raise click.ClickException("--execute requires --authorized")
        engine = BrowserCrawlEngine.for_program(database, program_id)
        out = engine.crawl(list(urls), max_pages=max_pages)
        _emit(out, as_json,
              [(f"Browser crawl: {out['pages']} pages, "
               f"{out['endpoints']} endpoints ingested "
               f"({out['static_assets']} static assets skipped).")])
    finally:
        database.close()


@research.command("drift")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--record", is_flag=True,
              help="Record recommendations for undocumented surface")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_drift(program_id: int, record: bool, db: str,
                   as_json: bool) -> None:
    """Compare declared OpenAPI spec against observed endpoints/params."""
    from ..platform.vuln.api_drift import ApiDriftEngine

    database = _database(db)
    try:
        out = ApiDriftEngine.for_program(database, program_id).report(
            record=record)
        counts = out["counts"]
        _emit(out, as_json,
              [(f"API drift: {counts['matched']} matched, "
               f"{counts['undocumented']} undocumented, "
               f"{counts['declared_not_observed']} declared-not-observed, "
               f"{counts['param_drift']} param-drift, "
               f"{counts['method_drift']} method-drift.")])
    finally:
        database.close()


@research.command("passive")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--root", "roots", multiple=True, required=True,
              help="Root domain (repeatable)")
@click.option("--source", "sources", multiple=True,
              type=click.Choice(["wayback", "urlscan", "commoncrawl"]),
              help="Archive source (repeatable; default all)")
@click.option("--execute", is_flag=True,
              help="Actually query the archives (default: plan only)")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_passive(program_id: int, roots: tuple, sources: tuple,
                     execute: bool, db: str, as_json: bool) -> None:
    """Collect archived URLs from free passive sources into endpoints."""
    from ..platform.intel.passive_sources import PassiveSourceEngine

    database = _database(db)
    try:
        chosen = sources or ("wayback", "urlscan", "commoncrawl")
        if not execute:
            _emit({"roots": list(roots), "sources": list(chosen),
                   "executed": False}, as_json,
                  [(f"Passive plan: {len(roots)} root(s) via "
                   f"{', '.join(chosen)}; nothing fetched."),
                   "Re-run with --execute to query the archives."])
            return
        engine = PassiveSourceEngine.for_program(database, program_id)
        out = {}
        for root in roots:
            out[root] = engine.collect(root, sources=tuple(chosen))
        stored = sum(r.get("stored", 0) for r in out.values())
        _emit({"roots": out, "stored": stored}, as_json,
              [f"Passive collection stored {stored} archived endpoint(s)."])
    finally:
        database.close()


@research.command("cloud")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--bucket", "buckets", multiple=True,
              help="Bucket spec: aws:<name>[:<region>], "
                   "azure:<account>/<container>, gcs:<name>, or full URL "
                   "(repeatable)")
@click.option("--execute", is_flag=True,
              help="Run unauthenticated listing probes (default: plan only)")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_cloud(program_id: int, buckets: tuple, execute: bool,
                   db: str, as_json: bool) -> None:
    """Probe AWS/Azure/GCS storage candidates for public listing."""
    from ..platform.vuln.cloud_storage import CloudStorageEngine

    database = _database(db)
    try:
        cfg = {"cloud": {"bucket_names": list(buckets)}}
        engine = CloudStorageEngine.for_program(database, program_id, cfg)
        if not execute:
            candidates = engine.discover()
            leaked = engine.leaked_credential_report()
            _emit({"candidates": candidates,
                   "leaked_credentials": leaked, "executed": False}, as_json,
                  [(f"Cloud plan: {len(candidates)} storage candidate(s), "
                   f"{len(leaked)} cloud-credential kind(s) in JS; "
                   "nothing probed."),
                   "Re-run with --execute to probe listing endpoints."])
            return
        import asyncio

        out = asyncio.run(engine.run(record=True))
        _emit(out, as_json,
              [(f"Cloud probes: {out['tested']} tested, "
               f"{out['exposures']} exposure(s), "
               f"{out['credential_recommendations']} credential "
               "recommendation(s).")])
    finally:
        database.close()


@research.command("monitor")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--record", is_flag=True,
              help="Persist regression recommendations and refresh hypotheses")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_monitor(program_id: int, record: bool, db: str,
                     as_json: bool) -> None:
    """Run-over-run finding delta between the two latest scans."""
    from ..platform.monitoring.bridge import MonitoringBridge

    database = _database(db)
    try:
        bridge = MonitoringBridge.for_program(database, program_id)
        out = bridge.apply(record=record)
        if not out.get("available"):
            _emit(out, as_json, ["No recorded findings to diff."])
            return
        _emit(out, as_json,
              [(f"Delta {out.get('previous_scan_id')} -> {out.get('scan_id')}: "
               f"{out['summary']}"),
               (f"Regressions: {out['regressions']}; "
               f"hypotheses refreshed: {out['refreshed']['hypotheses']} "
               f"for {out['refreshed']['endpoints']} endpoint(s)."),
               "" if record else "Dry run: pass --record to persist."])
    finally:
        database.close()


@research.command("execute")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--url", default="",
              help="Execute only this endpoint's plan (default: all profiles)")
@click.option("--authorized", is_flag=True,
              help="Authorize steps that require it (canary accounts only)")
@click.option("--max-steps", type=int, default=None,
              help="Cap steps per plan")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_execute(program_id: int, url: str, authorized: bool,
                     max_steps: int | None, db: str, as_json: bool) -> None:
    """Execute planner steps through the existing engines.

    Steps marked authorized_required are blocked unless --authorized is
    given; executor-level state-changing gates still apply.
    """
    import asyncio

    from ..platform.vuln import PlannerExecutor

    database = _database(db)
    try:
        executor = PlannerExecutor.for_program(database, program_id)
        if url:
            plan = executor.plan_for_url(url)
            if not plan:
                raise click.ClickException(
                    f"no endpoint profile for {url} (run research build first)")
            plans = [plan]
        else:
            plans = executor.plans_for_program(limit=50)
        results = asyncio.run(executor.execute_plans(
            plans, authorized=authorized, max_steps=max_steps))
        totals = {"executed": sum(r["executed"] for r in results),
                  "blocked": sum(r["blocked"] for r in results),
                  "skipped": sum(r["skipped"] for r in results),
                  "errors": sum(r["errors"] for r in results)}
        _emit({"authorized": authorized, "totals": totals,
               "results": results}, as_json,
              [f"Planner execution (authorized={authorized}): {totals}"])
    finally:
        database.close()


@research.command("revalidate")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--limit", type=int, default=500)
@click.option("--record", is_flag=True,
              help="Write learning outcomes and drift recommendations")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_revalidate(program_id: int, limit: int, record: bool,
                        db: str, as_json: bool) -> None:
    """Batch re-validate findings and detect verdict drift."""
    from ..platform.vuln import CalibrationEngine

    database = _database(db)
    try:
        engine = CalibrationEngine.for_program(database, program_id)
        out = engine.revalidate_program(limit=limit, record=record)
        _emit(out, as_json,
              [f"Revalidated {out['checked']} finding(s): {out['verdicts']}",
               f"Verdict drift: {len(out['changed'])} finding(s).",
               "" if record else "Dry run: pass --record to persist."])
    finally:
        database.close()


@research.command("calibration")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--limit", type=int, default=500)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_calibration(program_id: int, limit: int, db: str,
                         as_json: bool) -> None:
    """Per-program calibration view (verdicts, FP rate, adjustments)."""
    from ..platform.vuln import CalibrationEngine

    database = _database(db)
    try:
        engine = CalibrationEngine.for_program(database, program_id)
        out = engine.calibration_view(limit=limit)
        _emit(out, as_json,
              [(f"Findings: {out['findings_total']} "
               f"(fp_confirmed={out['fp_confirmed']}, "
               f"fp_rate={out['fp_rate']}, "
               f"validated_share={out['validated_share']})"),
               f"Verdicts: {out['verdicts']}"])
    finally:
        database.close()


@research.command("adaptive")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--limit", type=int, default=20,
              help="ranked actions to return")
@click.option("--findings", type=int, default=100,
              help="findings to stage this cycle")
@click.option("--record", is_flag=True,
              help="persist transitions, stages, learning and decisions")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_adaptive(program_id: int, limit: int, findings: int,
                      record: bool, db: str, as_json: bool) -> None:
    """Run one adaptive-reasoning cycle over stored research data."""
    from ..platform.vuln import AdaptiveReasoningEngine

    database = _database(db)
    try:
        engine = AdaptiveReasoningEngine.for_program(database, program_id)
        out = engine.run_cycle(record=record, limit=limit,
                               finding_limit=findings)
        narrative = list(out.get("narrative") or [])
        for item in out.get("ranked") or []:
            narrative.append(
                f"  [{item['score']}] {item['kind']} "
                f"{item.get('category')} @ {item.get('url')} "
                f"({item.get('status')})")
        if not record:
            narrative.append("Dry run: pass --record to persist.")
        _emit(out, as_json, narrative)
    finally:
        database.close()


@research.command("adaptive-chain")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--url", required=True)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_adaptive_chain(program_id: int, url: str, db: str,
                            as_json: bool) -> None:
    """Order one endpoint's hypotheses into an investigation chain."""
    from ..platform.vuln import AdaptiveReasoningEngine

    database = _database(db)
    try:
        out = AdaptiveReasoningEngine.for_program(
            database, program_id).chain_for_url(url)
        narrative = [
            f"{i['step']}. [{i['priority']}] {i['category']}: "
            f"{i['statement']}" for i in out.get("chain") or []
        ] or ["No hypotheses for this endpoint."]
        _emit(out, as_json, narrative)
    finally:
        database.close()


@research.command("adaptive-decisions")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", default=None,
              help="prioritization|hypothesis_transition|"
                   "validation_stage|recommendation_closure")
@click.option("--limit", type=int, default=100)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_adaptive_decisions(program_id: int, kind: str | None,
                                limit: int, db: str,
                                as_json: bool) -> None:
    """List the adaptive-reasoning decision ledger for a program."""
    database = _database(db)
    try:
        rows = database.list_reasoning_decisions(program_id, kind=kind,
                                                 limit=limit)
        narrative = [
            f"[{r['kind']}] {r['subject_kind']}:{r['subject_ref']} -> "
            f"{r['decision']} (confidence {r['confidence']}): "
            f"{r['rationale']}" for r in rows
        ] or ["No reasoning decisions recorded."]
        _emit({"decisions": rows}, as_json, narrative)
    finally:
        database.close()


@research.command("deep-assessment")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--limit", type=int, default=2000,
              help="endpoint profiles to analyse (0 = all, chunked)")
@click.option("--record", is_flag=True,
              help="persist boundary/flow hypotheses, profile "
                   "annotations and boundary decisions")
@click.option("--verify", is_flag=True,
              help="after reasoning, run the authorized flow-verification "
                   "probe (full sequence vs terminal-only) for each "
                   "inferred flow")
@click.option("--authorized", is_flag=True,
              help="confirm execution is authorized for this target "
                   "(required with --verify)")
@click.option("--identity", default=None,
              help="named authorized identity for the verification probe")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_deep_assessment(program_id: int, limit: int, record: bool,
                             verify: bool, authorized: bool,
                             identity: str | None, db: str,
                             as_json: bool) -> None:
    """Trust-boundary and application-flow reasoning over stored profiles."""

    if verify and not authorized:
        raise click.ClickException("--verify requires --authorized")
    from ..platform.vuln import DeepAssessmentEngine

    database = _database(db)
    try:
        engine = DeepAssessmentEngine.for_program(database, program_id)
        out = engine.run(record=record, limit=(limit or None))
        if verify:
            import asyncio

            out["verification"] = asyncio.run(engine.verify_flows(
                authorized=True, identity=identity))
        by_sink = out.get("by_sink") or {}
        narrative = [
            (f"Profiles: {out.get('profiles', 0)}  "
             f"Boundaries: {out.get('boundaries', 0)}  "
             f"Hypotheses: {out.get('hypotheses', 0)}  "
             f"Flow hypotheses: {out.get('flow_hypotheses', 0)} "
             f"({out.get('flows', 0)} inferred flows)"),
            "Sinks: " + (", ".join(f"{k}={v}" for k, v in
                                   sorted(by_sink.items(),
                                          key=lambda kv: -kv[1]))
                         or "none"),
        ]
        for item in out.get("top_boundaries") or []:
            narrative.append(
                f"  [{item['max_risk_points']}] {item['url']} "
                f"({', '.join(sorted(item.get('by_sink') or {}))})")
        narrative.append(
            f"Decisions recorded: {out.get('decisions_recorded', 0)}  "
            f"Profiles annotated: {out.get('annotated_profiles', 0)}")
        if out.get("profiles_truncated"):
            narrative.append(
                f"Truncated: analysed {out.get('profiles', 0)} of "
                f"{out.get('profiles_total', 0)} stored profiles "
                f"(limit {out.get('limit_applied')}); pass --limit 0 to "
                "analyse all profiles.")
        for item in out.get("verification") or []:
            ver = item.get("verification") or {}
            narrative.append(
                f"  [verify:{ver.get('status')}] {item.get('finalize_url', '')}"
                f" (full={ver.get('full_terminal_status')} "
                f"skip={ver.get('skip_terminal_status')} "
                f"equal={ver.get('terminal_normalized_equal')})")
        if not record:
            narrative.append("Dry run: pass --record to persist.")
        _emit(out, as_json, narrative)
    finally:
        database.close()


@research.command("source-assessment")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--path", "source_path", required=True,
              type=click.Path(file_okay=False, exists=True),
              help="local source tree to analyse statically")
@click.option("--record", is_flag=True,
              help="persist correlated sink hypotheses and per-sink "
                   "decisions for the planner")
@click.option("--semgrep-config", default=None,
              help="Semgrep config path/rule file for the optional "
                   "Semgrep pass (default: .semgrep.yml in --path)")
@click.option("--max-files", type=int, default=5000,
              help="maximum source files to ingest")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_source_assessment(program_id: int, source_path: str,
                               record: bool, semgrep_config: str | None,
                               max_files: int, db: str,
                               as_json: bool) -> None:
    """Static source analysis: taint flows to sinks, correlated to profiles."""
    from ..platform.source_assessment import SourceAssessmentEngine

    database = _database(db)
    try:
        cfg: dict = {"source_max_files": max_files}
        if semgrep_config:
            cfg["semgrep_config"] = semgrep_config
        engine = SourceAssessmentEngine.for_program(database, program_id,
                                                    cfg)
        try:
            out = engine.analyse(source_path, record=record)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        out["stored"] = engine.summary()["counts"]
        by_kind = out.get("by_sink_kind") or {}
        narrative = [
            (f"Files: {out.get('files_scanned', 0)} "
             f"({', '.join(f'{k}={v}' for k, v in
                            sorted((out.get('files_by_language') or {}).items())) or 'none'})  "
             f"Routes: {out.get('routes_found', 0)}  "
             f"Sinks: {out.get('sinks_found', 0)} "
             f"(tainted {out.get('sinks_tainted', 0)}, "
             f"correlated {out.get('correlated_sinks', 0)})"),
            "Sinks by kind: " + (", ".join(
                f"{k}={v}" for k, v in sorted(by_kind.items(),
                                              key=lambda kv: -kv[1]))
                                or "none"),
            f"Semgrep: ran={bool((out.get('semgrep') or {}).get('ran'))} "
            f"findings={(out.get('semgrep') or {}).get('findings', 0)}"
            + (f" ({(out.get('semgrep') or {}).get('reason')})"
               if (out.get("semgrep") or {}).get("reason") else ""),
        ]
        for item in out.get("top_sinks") or []:
            narrative.append(
                f"  [{item.get('confidence')}] {item.get('file')}:"
                f"{item.get('line')} {item.get('sink_kind')} "
                f"({item.get('rule')})"
                + (f" <- {item.get('source')}"
                   if item.get("tainted") else "")
                + (f" route={item.get('route')}" if item.get("route")
                   else ""))
        narrative.append(
            f"Hypotheses recorded: {out.get('hypotheses_recorded', 0)}  "
            f"Decisions recorded: {out.get('decisions_recorded', 0)} "
            f"(existing {out.get('decisions_existing', 0)})  "
            f"Stored sinks: {out['stored'].get('stored_sinks', 0)}")
        if not record:
            narrative.append("Dry run: pass --record to persist.")
        _emit(out, as_json, narrative)
    finally:
        database.close()


@research.command("ai-explain")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--finding", "finding_id", type=int, required=True)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_ai_explain(program_id: int, finding_id: int, db: str,
                        as_json: bool) -> None:
    """Explain a finding (LLM when enabled/opted-in, else heuristic)."""
    from ..platform.ai.triage import AITriage

    database = _database(db)
    try:
        triage = AITriage.for_program(database, program_id)
        out = triage.explain_finding(finding_id)
        _emit(out, as_json,
              [f"[{out.get('source')}] {out.get('text', '')}"])
    finally:
        database.close()


@research.command("ai-validate")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--finding", "finding_id", type=int, required=True)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_ai_validate(program_id: int, finding_id: int, db: str,
                         as_json: bool) -> None:
    """Deterministic validation verdict (+ optional LLM rationale)."""
    from ..platform.ai.triage import AITriage

    database = _database(db)
    try:
        triage = AITriage.for_program(database, program_id)
        out = triage.validate_finding(finding_id)
        _emit(out, as_json,
              [(f"Verdict: {out.get('verdict')} "
               f"(score={(out.get('assessment') or {}).get('score')}, "
               f"source={out.get('source')})"),
               out.get("llm_rationale") or "No LLM rationale (heuristic)."])
    finally:
        database.close()


@research.command("ai-payloads")
@click.option("--context", required=True,
              help="Parameter context (amount, identifier, email, ...)")
@click.option("--value", "value_sample", default="")
@click.option("--count", type=int, default=3)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_ai_payloads(context: str, value_sample: str, count: int,
                         db: str, as_json: bool) -> None:
    """Suggest canary payloads (PayloadGenerator; LLM may re-rank only)."""
    from ..platform.ai.triage import AITriage

    database = _database(db)
    try:
        triage = AITriage.for_program(database, 0)
        out = triage.suggest_payloads(context, value_sample, count)
        _emit(out, as_json,
              [f"[{out.get('source')}] values: {out.get('values')}"])
    finally:
        database.close()


@research.command("ai-query")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--question", required=True)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_ai_query(program_id: int, question: str, db: str,
                      as_json: bool) -> None:
    """Ask a natural-language question over stored program data."""
    from ..platform.ai.triage import AITriage

    database = _database(db)
    try:
        triage = AITriage.for_program(database, program_id)
        out = triage.query(question)
        lines = [f"Intent: {out.get('intent')} (source={out.get('source')})"]
        if out.get("narrative"):
            lines.append(out["narrative"])
        _emit(out, as_json, lines)
    finally:
        database.close()


# -- attached to the existing findings group ------------------------------
@research.command("diff")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_diff(program_id: int, db: str, as_json: bool) -> None:
    """Run-over-run diff report (new/resolved/changed/regressions)."""
    from ..platform.vuln import DiffReportEngine

    database = _database(db)
    try:
        report = DiffReportEngine.for_program(
            database, program_id).report()
        if report.get("available"):
            _emit(report, as_json, report["markdown"])
        else:
            _emit(report, as_json,
                  [f"unavailable: {report.get('reason')}"])
    finally:
        database.close()


@research.command("sla")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--apply", is_flag=True,
              help="assign severity-policy due dates where missing")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_sla(program_id: int, apply: bool, db: str,
                 as_json: bool) -> None:
    """SLA aging report; refreshes SLA states and records breach
    recommendations. Due dates are assigned only with --apply."""
    from ..platform.vuln import SlaAgingEngine

    database = _database(db)
    try:
        engine = SlaAgingEngine.for_program(database, program_id)
        out = engine.apply(record=True, assign_due=apply)
        report = out["report"]
        _emit(out, as_json,
              [(f"open={report['totals']['open']} "
               f"breached={report['totals']['breached']} "
               f"due_soon={report['totals']['due_soon']} "
               f"no_due={report['totals']['no_due']}"),
               (f"assigned_due={len(out['assigned_due'])} "
               f"recommendations={out['recommendations']}")])
    finally:
        database.close()


@research.command("sync")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--finding", "finding_ids", type=int, multiple=True,
              required=True, help="finding id(s) to sync (repeatable)")
@click.option("--system", type=click.Choice(["github", "jira"]),
              default="github")
@click.option("--pull", is_flag=True,
              help="pull remote state (default: push/create)")
@click.option("--execute", is_flag=True,
              help="contact the tracker (default: plan only)")
@click.option("--github-repo", default=None)
@click.option("--jira-base", default=None)
@click.option("--jira-project", default="SEC")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_sync(program_id: int, finding_ids: tuple, system: str,
                  pull: bool, execute: bool, github_repo: str,
                  jira_base: str, jira_project: str, db: str,
                  as_json: bool) -> None:
    """Bidirectional Jira/GitHub sync with dedupe keys.

    Push searches the tracker for the dedupe marker before creating,
    so re-runs never duplicate issues. Tokens come from the
    GITHUB_TOKEN / JIRA_TOKEN environment variables."""
    import os

    from ..ops.tracker_sync import TrackerSync, dedupe_key
    from ..risk.findings import FindingWorkflow

    database = _database(db)
    try:
        if not execute:
            workflow = FindingWorkflow(database)
            plan = []
            for finding_id in finding_ids:
                finding = workflow.get(finding_id)
                plan.append({"finding_id": finding_id,
                             "dedupe_key": dedupe_key(program_id,
                                                      finding),
                             "system": system,
                             "action": "pull" if pull else "push"})
            _emit({"mode": "plan", "plan": plan}, as_json,
                  ["plan only; re-run with --execute to sync"])
            return
        integ = {}
        if github_repo:
            integ["github_repo"] = github_repo
        if os.environ.get("GITHUB_TOKEN"):
            integ["github_token"] = os.environ["GITHUB_TOKEN"]
        if jira_base:
            integ["jira_base"] = jira_base
        integ["jira_project"] = jira_project
        if os.environ.get("JIRA_TOKEN"):
            integ["jira_token"] = os.environ["JIRA_TOKEN"]
        syncer = TrackerSync(database, program_id,
                             {"integrations": integ})
        out = syncer.sync(list(finding_ids), system=system,
                          push=not pull)
        _emit(out, as_json, [(f"pushed={out['pushed']} "
                             f"pulled={out['pulled']} "
                             f"errors={out['errors']}")])
    finally:
        database.close()


@research.command("archival")
@click.option("--program", "program_id", type=int, default=None,
              help="scope to one program (default: instance-wide)")
@click.option("--strip-days", type=int, default=30,
              help="blank heavy crawl payloads older than this")
@click.option("--purge-days", type=int, default=180,
              help="delete crawl rows older than this")
@click.option("--execute", is_flag=True,
              help="apply changes (default: plan only)")
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_archival(program_id: int, strip_days: int, purge_days: int,
                      execute: bool, db: str, as_json: bool) -> None:
    """Crawl-data archival maintenance (plan by default)."""
    from ..platform.ops.archival import CrawlArchival

    database = _database(db)
    try:
        engine = CrawlArchival(database, program_id)
        out = engine.run(strip_days=strip_days, purge_days=purge_days,
                         execute=execute)
        _emit(out, as_json,
              [(f"strip_rows={out['strip_rows']} "
               f"purge_urls={out['purge_urls']} "
               f"purge_params={out['purge_params']} "
               f"purge_forms={out['purge_forms']}"),
               "plan only; re-run with --execute to apply"
               if not execute else "archival applied"])
    finally:
        database.close()


@research.command("distributed")
@click.option("--queue", default="default")
@click.option("--lease-seconds", type=int, default=300)
@click.option("--execute", is_flag=True,
              help="run the reclaim/execution loop (default: plan only)")
@click.option("--reclaim-only", is_flag=True,
              help="with --execute, only reclaim stale leases")
@click.option("--echo-handler", is_flag=True,
              help="serve queued tasks with the echo handler")
@click.option("--aek-handler", is_flag=True,
              help="serve queued 'aek' tasks via the ExecutionService")
@click.option("--crawl-handler", is_flag=True,
              help="serve queued crawler tasks ('crawler.run' and "
                   "single-URL 'crawl_url' refreshes) via CrawlerEngine")
@click.option("--handler", "handler_names", multiple=True,
              help="task name(s) the echo handler serves")
@click.option("--allow-sqlite", is_flag=True,
              help="allow non-Postgres databases (single-node only)")
@click.option("--max-tasks", type=int, default=100)
@click.option("--db", default="scanner.db")
@click.option("--json", "as_json", is_flag=True)
def research_distributed(queue: str, lease_seconds: int, execute: bool,
                         reclaim_only: bool, echo_handler: bool,
                         aek_handler: bool, crawl_handler: bool,
                         handler_names: tuple, allow_sqlite: bool,
                         max_tasks: int, db: str, as_json: bool) -> None:
    """Distributed task queue: lease reclaim and opt-in execution.

    Execution requires PostgreSQL (safe cross-process claiming);
    pass --allow-sqlite only for single-node local runs."""
    from ..platform.infra.distributed_runner import DistributedRunner

    database = _database(db)
    try:
        if not execute:
            stale = database.reclaim_stale_tasks(
                lease_seconds, queue, dry_run=True)
            out = {"mode": "plan", "postgres": database.is_postgres(),
                   "queue": queue, "lease_seconds": lease_seconds,
                   "stale_leases": stale,
                   "task_stats": database.task_stats()}
            _emit(out, as_json,
                  [f"stale leases: {stale}",
                   "re-run with --execute to reclaim/execute"])
            return
        runner = DistributedRunner(
            database, queue=queue, lease_seconds=lease_seconds,
            require_postgres=not allow_sqlite)
        if echo_handler:
            runner.register_echo_handler(*(handler_names or ("echo",)))
        if aek_handler:
            from ..platform.execution.bootstrap import distributed_aek_handler

            runner.register_handler("aek", distributed_aek_handler(database))
        if crawl_handler:
            from ..platform.crawler.queue import (
                CRAWL_TASK,
                CRAWL_URL_TASK,
                make_handler,
                make_single_url_handler,
            )

            # DistributedRunner handlers receive the full task dict;
            # crawler handlers receive the payload.
            runner.register_handler(
                CRAWL_TASK,
                lambda task: make_handler(database)(task["payload"]))
            runner.register_handler(
                CRAWL_URL_TASK,
                lambda task: make_single_url_handler(database)(
                    task["payload"]))
        if reclaim_only:
            out = {"mode": "reclaim", "reclaimed": runner.reclaim_stale(),
                   "health": runner.health()}
        else:
            out = {"mode": "execute",
                   "ran": runner.run_until_empty(max_tasks),
                   "health": runner.health()}
        _emit(out, as_json)
    finally:
        database.close()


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
