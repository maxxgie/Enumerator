from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

import click
from rich.console import Console

from ..core.db import Database, _now
from ..platform.intel import IntelStore
from ..reporting.report import Report
from ..reporting.reporting import ReportPlatform
from ..risk.findings import FindingWorkflow, WorkflowError

if TYPE_CHECKING:
    from scanner.platform.business_logic import ParamType  # type: ignore[attr-defined]

console = Console()


def _database(path: str) -> Database:
    return Database(path)


def _close(database: Database) -> None:
    database.close()


def _finding_or_fail(database: Database, finding_id: int) -> dict:
    row = database.get_finding(finding_id)
    if row is None:
        raise click.ClickException(f"finding {finding_id} not found")
    return row


def _workflow(database: Database) -> FindingWorkflow:
    return FindingWorkflow(database)


def _print_finding(row: dict) -> None:
    title = row.get("title") or ""
    vuln_class = row.get("class") or row.get("vuln_class") or ""
    console.print(
        f"[bold]Finding {row.get('id')}[/bold] {row.get('subdomain') or '-'}"
        + (f" [yellow]{title}[/yellow]" if title else "")
        + (f" class={vuln_class}" if vuln_class else "")
        + f" service={row.get('service') or '-'} target={row.get('target') or '-'}"
    )
    console.print(
        f"status={row.get('status')} workflow={row.get('workflow_status')} "
        f"severity={row.get('severity')} confidence={row.get('confidence', '-')} "
        f"http={row.get('http_status', '-')}"
    )
    if row.get("cwe"):
        console.print(f"cwe={row['cwe']}")
    evidence = (row.get("evidence") or "").strip()
    if evidence:
        console.print(f"evidence: {evidence[:300]}")
    console.print(
        f"assignee={row.get('assignee') or '-'} team={row.get('team') or '-'} "
        f"due={row.get('due_at') or '-'} sla={row.get('sla_state') or '-'}"
    )


def _result_from_finding(row: dict) -> dict:
    return {
        "subdomain": row.get("subdomain") or row.get("target") or "",
        "service": row.get("service"),
        "matched_service": (row.get("matched_service") or row.get("service")
                            or row.get("class") or row.get("title")),
        "title": row.get("title"),
        "class": row.get("class") or row.get("vuln_class"),
        "vuln_class": row.get("class") or row.get("vuln_class"),
        "final_target": row.get("target") or row.get("final_target"),
        "target": row.get("target"),
        "status": row.get("status") or "vulnerable",
        "confidence": row.get("confidence"),
        "http_status": row.get("http_status"),
        "risk": {"severity": row.get("severity") or "informational"},
        "proof": {
            "level": "confirmed" if row.get("status") == "vulnerable" else "probable",
            "score": 0,
        },
        "validation": {},
        "evidence": row.get("evidence") or "",
    }


def _program_root(database: Database, program_id: int) -> str:
    for row in database.list_targets(program_id, "domain"):
        return row["value"]
    return f"program-{program_id}"


@click.group()
def findings() -> None:
    """Finding lifecycle, comments, evidence, and workflow board."""


@findings.command("list")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--severity", default=None)
@click.option("--status", default=None)
@click.option("--service", default=None)
@click.option("--limit", type=int, default=100)
@click.option("--offset", type=int, default=0)
def findings_list(db: str, program_id: int | None, severity: str | None,
                  status: str | None, service: str | None, limit: int,
                  offset: int) -> None:
    """List persisted findings."""
    database = _database(db)
    rows = database.list_findings(limit=limit, offset=offset,
                                  severity=severity, status=status,
                                  service=service)
    if program_id is not None:
        rows = [r for r in rows if r.get("program_id") == program_id]
    for row in rows:
        console.print(
            f"{row['id']:<6} {row['severity']:<12} {row['workflow_status']:<12} "
            f"{row['subdomain']} -> {row['target'] or '-'}"
        )
    _close(database)


@findings.command("show")
@click.argument("finding_id", type=int)
@click.option("--db", default="scanner.db")
def findings_show(finding_id: int, db: str) -> None:
    """Show one finding with comments, events, and evidence."""
    database = _database(db)
    row = _finding_or_fail(database, finding_id)
    _print_finding(row)
    console.print("comments")
    for item in database.list_finding_comments(finding_id):
        console.print(f"  {item['created_at']} {item['author']}: {item['body']}")
    console.print("timeline")
    for item in database.list_finding_events(finding_id):
        console.print(f"  {item['created_at']} {item['event']} {item['detail']}")
    console.print("evidence")
    for item in database.list_evidence(finding_id):
        console.print(
            f"  {item['id']} v{item['version']} {item['filename']} "
            f"{item['sha256'][:16] if item['sha256'] else '-'}"
        )
    _close(database)


@findings.command("transition")
@click.argument("finding_id", type=int)
@click.argument("target")
@click.option("--actor", default="cli")
@click.option("--note", default="")
@click.option("--db", default="scanner.db")
def findings_transition(finding_id: int, target: str, actor: str, note: str,
                        db: str) -> None:
    """Move a finding through the lifecycle state machine."""
    database = _database(db)
    try:
        row = _workflow(database).transition(finding_id, target, actor, note)
    except WorkflowError as exc:
        raise click.ClickException(str(exc)) from exc
    _print_finding(row)
    _close(database)


@findings.command("assign")
@click.argument("finding_id", type=int)
@click.argument("assignee")
@click.option("--team", default=None)
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_assign(finding_id: int, assignee: str, team: str | None,
                    actor: str, db: str) -> None:
    """Assign a finding to an owner."""
    database = _database(db)
    row = _workflow(database).assign(finding_id, assignee, actor, team)
    _print_finding(row)
    _close(database)


@findings.command("severity")
@click.argument("finding_id", type=int)
@click.argument("severity")
@click.option("--reason", default="")
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_severity(finding_id: int, severity: str, reason: str, actor: str,
                      db: str) -> None:
    """Change finding severity with an audit event."""
    database = _database(db)
    try:
        row = _workflow(database).set_severity(finding_id, severity, actor, reason)
    except WorkflowError as exc:
        raise click.ClickException(str(exc)) from exc
    _print_finding(row)
    _close(database)


@findings.command("remediation")
@click.argument("finding_id", type=int)
@click.argument("text")
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_remediation(finding_id: int, text: str, actor: str,
                         db: str) -> None:
    """Set remediation guidance."""
    database = _database(db)
    row = _workflow(database).set_remediation(finding_id, text, actor)
    _print_finding(row)
    _close(database)


@findings.command("comment")
@click.argument("finding_id", type=int)
@click.argument("body")
@click.option("--author", default="cli")
@click.option("--external", is_flag=True, help="Mark comment as externally visible.")
@click.option("--db", default="scanner.db")
def findings_comment(finding_id: int, body: str, author: str, external: bool,
                     db: str) -> None:
    """Add an internal or external comment."""
    database = _database(db)
    row = _workflow(database).comment(finding_id, author, body, not external)
    console.print(row)
    _close(database)


@findings.command("timeline")
@click.argument("finding_id", type=int)
@click.option("--db", default="scanner.db")
def findings_timeline(finding_id: int, db: str) -> None:
    """Show the immutable finding event timeline."""
    database = _database(db)
    _finding_or_fail(database, finding_id)
    for row in _workflow(database).timeline(finding_id):
        console.print(f"{row['created_at']} {row['event']} {row['detail']}")
    _close(database)


@findings.command("board")
@click.option("--status", default=None)
@click.option("--db", default="scanner.db")
def findings_board(status: str | None, db: str) -> None:
    """Show the kanban board grouped by workflow status."""
    database = _database(db)
    board = _workflow(database).board(status)
    for state, rows in board.items():
        if rows:
            console.print(f"[bold]{state}[/bold] ({len(rows)})")
            for row in rows:
                console.print(
                    f"  {row['id']:<6} {row['severity']:<12} "
                    f"{row['subdomain']} assignee={row['assignee'] or '-'}"
                )
    _close(database)


@findings.command("duplicates")
@click.option("--db", default="scanner.db")
def findings_duplicates(db: str) -> None:
    """List duplicate finding groups."""
    database = _database(db)
    groups = _workflow(database).find_duplicates()
    for group in groups:
        console.print(",".join(str(i) for i in group))
    _close(database)


@findings.command("dedupe")
@click.argument("finding_id", type=int)
@click.argument("duplicate_of", type=int)
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_dedupe(finding_id: int, duplicate_of: int, actor: str,
                    db: str) -> None:
    """Mark a finding as a duplicate of another finding."""
    database = _database(db)
    try:
        _print_finding(_workflow(database).dedupe(finding_id, duplicate_of,
                                                  actor=actor))
    except WorkflowError as exc:
        console.print(f"[bold red]WORKFLOW ERROR:[/bold red] {exc}")
        raise SystemExit(1)
    _close(database)


@findings.command("cvss")
@click.argument("finding_id", type=int)
@click.argument("vector")
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_cvss(finding_id: int, vector: str, actor: str, db: str) -> None:
    """Set a CVSS 3.1/4.0 vector and derive the severity."""
    database = _database(db)
    _print_finding(_workflow(database).set_cvss(finding_id, vector,
                                                actor=actor))
    _close(database)


@findings.command("cwe")
@click.argument("finding_id", type=int)
@click.argument("cwe")
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_cwe(finding_id: int, cwe: str, actor: str, db: str) -> None:
    """Set the CWE identifier and derive a default severity."""
    database = _database(db)
    _print_finding(_workflow(database).set_cwe(finding_id, cwe, actor=actor))
    _close(database)


@findings.command("promote")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--candidate", "candidate_id", type=int, required=True)
@click.option("--evidence-id", default="")
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_promote(program_id: int, candidate_id: int, evidence_id: str,
                     actor: str, db: str) -> None:
    """Create a New finding from a validated vulnerability candidate."""
    database = _database(db)
    candidate = database.get_vuln_candidate(program_id, candidate_id)
    if candidate is None:
        console.print(f"[bold red]unknown candidate: {candidate_id}[/bold red]")
        raise SystemExit(1)
    _print_finding(_workflow(database).promote_candidate(
        candidate, program_id=program_id, evidence_id=evidence_id,
        actor=actor))
    _close(database)


@findings.command("compare")
@click.argument("finding_id_a", type=int)
@click.argument("finding_id_b", type=int)
@click.option("--db", default="scanner.db")
def findings_compare(finding_id_a: int, finding_id_b: int, db: str) -> None:
    """Compare two findings field by field."""
    database = _database(db)
    console.print(_workflow(database).compare(finding_id_a, finding_id_b))
    _close(database)


@findings.command("due")
@click.argument("finding_id", type=int)
@click.argument("due_at")
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_due(finding_id: int, due_at: str, actor: str, db: str) -> None:
    """Set an SLA due timestamp."""
    database = _database(db)
    _print_finding(_workflow(database).set_due(finding_id, due_at, actor))
    _close(database)


@findings.command("escalate")
@click.argument("finding_id", type=int)
@click.option("--actor", default="cli")
@click.option("--note", default="")
@click.option("--db", default="scanner.db")
def findings_escalate(finding_id: int, actor: str, note: str, db: str) -> None:
    """Escalate a finding."""
    database = _database(db)
    _print_finding(_workflow(database).escalate(finding_id, actor, note))
    _close(database)


@findings.command("false-positive")
@click.argument("finding_id", type=int)
@click.option("--actor", default="cli")
@click.option("--note", default="")
@click.option("--db", default="scanner.db")
def findings_false_positive(finding_id: int, actor: str, note: str,
                            db: str) -> None:
    """Confirm a finding as a false positive and close it."""
    database = _database(db)
    _print_finding(_workflow(database).confirm_false_positive(
        finding_id, actor, note))
    _close(database)


@findings.command("accept-risk")
@click.argument("finding_id", type=int)
@click.option("--actor", default="cli")
@click.option("--reason", default="")
@click.option("--db", default="scanner.db")
def findings_accept_risk(finding_id: int, actor: str, reason: str,
                         db: str) -> None:
    """Record risk acceptance."""
    database = _database(db)
    _print_finding(_workflow(database).accept_risk(finding_id, actor, reason))
    _close(database)


@findings.command("approve")
@click.argument("finding_id", type=int)
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_approve(finding_id: int, actor: str, db: str) -> None:
    """Record finding approval."""
    database = _database(db)
    _print_finding(_workflow(database).approve(finding_id, actor))
    _close(database)


@findings.command("verify")
@click.argument("finding_id", type=int)
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_verify(finding_id: int, actor: str, db: str) -> None:
    """Verify remediation for a fixed finding."""
    database = _database(db)
    try:
        row = _workflow(database).verify_remediation(finding_id, actor)
    except WorkflowError as exc:
        raise click.ClickException(str(exc)) from exc
    _print_finding(row)
    _close(database)


@findings.command("template")
@click.argument("finding_id", type=int)
@click.argument("template")
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def findings_template(finding_id: int, template: str, actor: str,
                      db: str) -> None:
    """Apply a finding template."""
    database = _database(db)
    try:
        row = _workflow(database).apply_template(finding_id, template, actor)
    except WorkflowError as exc:
        raise click.ClickException(str(exc)) from exc
    _print_finding(row)
    _close(database)


@click.group()
def evidence() -> None:
    """Versioned finding evidence attachments."""


@evidence.command("list")
@click.option("--finding-id", type=int, required=True)
@click.option("--db", default="scanner.db")
def evidence_list(finding_id: int, db: str) -> None:
    """List evidence versions for a finding."""
    database = _database(db)
    _finding_or_fail(database, finding_id)
    for row in database.list_evidence(finding_id):
        console.print(
            f"{row['id']:<6} v{row['version']} {row['filename']} "
            f"{row['sha256'] or '-'} {row['path']}"
        )
    _close(database)


@evidence.command("attach")
@click.option("--finding-id", type=int, required=True)
@click.option("--file", "file_path", required=True)
@click.option("--actor", default="cli")
@click.option("--db", default="scanner.db")
def evidence_attach(finding_id: int, file_path: str, actor: str,
                    db: str) -> None:
    """Attach a file as a new evidence version."""
    path = Path(file_path)
    if not path.is_file():
        raise click.ClickException(f"file not found: {file_path}")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    database = _database(db)
    _finding_or_fail(database, finding_id)
    row = _workflow(database).attach_evidence(
        finding_id, path.name, str(path.resolve()), digest, actor)
    console.print(row)
    _close(database)


@evidence.command("verify")
@click.option("--finding-id", type=int, required=True)
@click.option("--db", default="scanner.db")
def evidence_verify(finding_id: int, db: str) -> None:
    """Recompute evidence hashes and report mismatches."""
    database = _database(db)
    _finding_or_fail(database, finding_id)
    for row in database.list_evidence(finding_id):
        path = Path(row["path"])
        if not path.is_file():
            console.print(f"[red]{row['id']} missing {row['path']}[/red]")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        state = "ok" if actual == row["sha256"] else "mismatch"
        console.print(f"{row['id']} {state} {row['filename']}")
    _close(database)


@evidence.command("add")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", default="file")
@click.option("--file", "file_path", default=None)
@click.option("--tags", default="")
@click.option("--finding-id", type=int, default=None)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def evidence_add(program_id: int, kind: str, file_path: str | None,
                 tags: str, finding_id: int | None, config: str,
                 db: str) -> None:
    """Add a tamper-evident evidence artifact (hashed, chained, encrypted)."""
    from ..core.config import load_config
    from ..platform.vuln import EvidenceStore
    database = _database(db)
    cfg = load_config(config).model_dump()
    store = EvidenceStore.for_program(database, program_id, cfg)
    tag_list = [t for t in tags.split(",") if t]
    try:
        row = store.add(kind, path=file_path, tags=tag_list,
                        finding_id=finding_id)
    except (ValueError, OSError) as exc:
        console.print(f"[bold red]EVIDENCE ERROR:[/bold red] {exc}")
        raise SystemExit(1)
    console.print(json.dumps(row, indent=2, default=str))
    _close(database)


@evidence.command("show")
@click.argument("evidence_id", type=int)
@click.option("--db", default="scanner.db")
def evidence_show(evidence_id: int, db: str) -> None:
    """Show one evidence record with its links and chain entry."""
    from ..platform.vuln import EvidenceStore
    database = _database(db)
    row = EvidenceStore.for_program(database, 0).show(evidence_id)
    console.print(json.dumps(row, indent=2, default=str))
    _close(database)


@evidence.command("verify-chain")
@click.option("--program", "program_id", type=int, default=0)
@click.option("--db", default="scanner.db")
def evidence_verify_chain(program_id: int, db: str) -> None:
    """Verify evidence hashes and the hash-chain linkage."""
    from ..platform.vuln import EvidenceStore
    database = _database(db)
    out = EvidenceStore.for_program(database, program_id).verify()
    console.print(json.dumps(out, indent=2, default=str))
    _close(database)


@evidence.command("export")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--out", "out_dir", required=True)
@click.option("--db", default="scanner.db")
def evidence_export(program_id: int, out_dir: str, db: str) -> None:
    """Export an evidence bundle (manifest + files, redacted text copies)."""
    from ..platform.vuln import EvidenceStore
    database = _database(db)
    out = EvidenceStore.for_program(database, program_id).export(out_dir)
    console.print(json.dumps(out, indent=2, default=str))
    _close(database)


@click.group()
def reports() -> None:
    """Report generation, history, approval, and signing."""


@reports.command("list")
@click.option("--limit", type=int, default=100)
@click.option("--offset", type=int, default=0)
@click.option("--db", default="scanner.db")
def reports_list(limit: int, offset: int, db: str) -> None:
    """List scan reports and report-platform metadata."""
    database = _database(db)
    for row in database.list_reports(limit=limit, offset=offset):
        console.print(
            f"scan {row['id']:<6} {row['created_at']} {row['format']:<8} "
            f"{row['path']}"
        )
    for row in database.list_report_meta(limit=limit):
        console.print(
            f"meta {row['id']:<6} {row['created_at']} {row['status']:<10} "
            f"{row['fmt']:<8} {row['path']}"
        )
    _close(database)


@reports.command("generate")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--out", default="reports")
@click.option("--format", "fmt", default="all",
              type=click.Choice(["all", "json", "csv", "md", "html", "xml",
                                 "sarif", "pdf"]))
@click.option("--db", default="scanner.db")
def reports_generate(program_id: int, out: str, fmt: str, db: str) -> None:
    """Generate a report from persisted findings."""
    database = _database(db)
    rows = [r for r in database.list_findings(limit=1000)
            if r.get("program_id") == program_id]
    results = [_result_from_finding(r) for r in rows]
    roots = [_program_root(database, program_id)]
    saved = Report(out).save(roots, results, 0.0)
    for key, path in saved.items():
        if isinstance(path, str):
            database.add_report_meta(path, key)
    if fmt == "all":
        for key, path in saved.items():
            if isinstance(path, str):
                console.print(f"{key}: {path}")
    else:
        path = saved.get(fmt)
        if not path:
            raise click.ClickException(f"{fmt} report was not generated")
        console.print(path)
    _close(database)


@reports.command("executive")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--out", default="reports")
@click.option("--db", default="scanner.db")
def reports_executive(program_id: int, out: str, db: str) -> None:
    """Generate an executive summary from persisted findings."""
    database = _database(db)
    rows = [r for r in database.list_findings(limit=1000)
            if r.get("program_id") == program_id]
    results = [_result_from_finding(r) for r in rows]
    path = Report(out).save_executive(
        [_program_root(database, program_id)], results, 0.0)
    database.add_report_meta(path, "md")
    console.print(path)
    _close(database)


@reports.command("compare")
@click.option("--previous", required=True)
@click.option("--current", required=True)
def reports_compare(previous: str, current: str) -> None:
    """Compare two scan JSON reports."""
    previous_data = json.loads(Path(previous).read_text(encoding="utf-8"))
    current_data = json.loads(Path(current).read_text(encoding="utf-8"))
    delta = Report(".").compare(
        previous_data.get("results", []), current_data.get("results", []))
    console.print(delta)


@reports.command("approve")
@click.argument("report_id", type=int)
@click.option("--approver", required=True)
@click.option("--dir", "report_dir", default="reports")
@click.option("--db", default="scanner.db")
def reports_approve(report_id: int, approver: str, report_dir: str,
                    db: str) -> None:
    """Approve a report-platform report."""
    database = _database(db)
    ReportPlatform(Report(report_dir), database).approve(report_id, approver)
    console.print(f"approved report {report_id}")
    _close(database)


@reports.command("sign")
@click.argument("report_id", type=int)
@click.option("--dir", "report_dir", default="reports")
@click.option("--db", default="scanner.db")
def reports_sign(report_id: int, report_dir: str, db: str) -> None:
    """Sign a report-platform report."""
    database = _database(db)
    signature = ReportPlatform(Report(report_dir), database).sign(report_id)
    console.print(signature)
    _close(database)


@reports.command("verify")
@click.argument("report_id", type=int)
@click.option("--dir", "report_dir", default="reports")
@click.option("--db", default="scanner.db")
def reports_verify(report_id: int, report_dir: str, db: str) -> None:
    """Verify a report signature."""
    database = _database(db)
    ok = ReportPlatform(Report(report_dir), database).verify_signature(report_id)
    console.print("ok" if ok else "invalid")
    _close(database)


@click.group()
def report() -> None:
    """Bugcrowd-style per-finding report generation (spec 15)."""


@report.command("generate")
@click.option("--finding", "finding_id", type=int, required=True)
@click.option("--format", "fmt", default=None,
              type=click.Choice(["md", "html", "json"]))
@click.option("--template", "template_name", default=None)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def report_generate(finding_id: int, fmt: str | None, template_name: str | None,
                    config: str, db: str) -> None:
    """Render a submission-ready report for one finding."""
    from ..core.config import load_config
    from ..reporting.bugcrowd import BugcrowdReportBuilder
    database = _database(db)
    finding = _finding_or_fail(database, finding_id)
    cfg = load_config(config).model_dump()
    program_id = finding["program_id"] or 1
    try:
        out = BugcrowdReportBuilder.for_program(
            database, program_id, cfg).generate(
            finding_id, fmt=fmt, template_name=template_name)
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc))
    console.print(json.dumps(out, indent=2, default=str))
    _close(database)


@report.group("template")
def report_template() -> None:
    """Manage report templates."""


@report_template.command("list")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def report_template_list(config: str, db: str) -> None:
    """List built-in and stored report templates."""
    from ..core.config import load_config
    from ..reporting.bugcrowd import BugcrowdReportBuilder
    database = _database(db)
    cfg = load_config(config).model_dump()
    for row in BugcrowdReportBuilder.for_program(database, 0, cfg).list_templates():
        console.print(f"{row['name']:<12} v{row['version']:<8} {row['format']}")
    _close(database)


@report_template.command("add")
@click.option("--name", required=True)
@click.option("--body-file", "body_file", required=True)
@click.option("--version", default="1")
@click.option("--format", "fmt", default="md",
              type=click.Choice(["md", "html", "json"]))
@click.option("--db", default="scanner.db")
def report_template_add(name: str, body_file: str, version: str, fmt: str,
                        db: str) -> None:
    """Register a custom report template from a file."""
    database = _database(db)
    body = Path(body_file).read_text(encoding="utf-8")
    tid = database.create_report_template(name, body, version, fmt)
    console.print(f"registered template {name} (id {tid})")
    _close(database)


@click.group()
def tech() -> None:
    """Technology intelligence: passive signature detection (spec 16)."""


def _parse_raw_http(raw: str) -> dict:
    """Parse a raw HTTP response into headers/body sources."""
    text = raw.replace("\r\n", "\n")
    head, _, body = text.partition("\n\n")
    headers = {}
    for line in head.split("\n")[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
    return {"headers": headers, "body": body}


@tech.command("detect")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset-id", type=int, default=None)
@click.option("--file", "file_path", default=None,
              help="Raw HTTP response file for --asset-id.")
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def tech_detect(program_id: int, asset_id: int | None, file_path: str | None,
                config: str, db: str) -> None:
    """Detect technologies for a program's assets and persist them."""
    from ..core.config import load_config
    from ..platform.intel import TechEngine
    database = _database(db)
    cfg = load_config(config).model_dump()
    engine = TechEngine.for_program(database, program_id, cfg)
    if asset_id is not None:
        sources = {}
        if file_path:
            sources = _parse_raw_http(Path(file_path).read_text(
                encoding="utf-8", errors="replace"))
        else:
            asset = next((a for a in database.list_network_assets(program_id)
                          if a["id"] == asset_id), None)
            sources = (asset or {}).get("metadata") or {}
        hits = engine.detect_and_store(asset_id, sources)
        console.print(json.dumps(hits, indent=2, default=str))
        _close(database)
        return
    total = 0
    for asset in database.list_network_assets(program_id):
        hits = engine.detect_and_store(asset["id"], asset.get("metadata") or {})
        total += len(hits)
    console.print(f"detected {total} technology hits across assets")
    _close(database)


@tech.command("list")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--category", default=None)
@click.option("--db", default="scanner.db")
def tech_list(program_id: int | None, category: str | None, db: str) -> None:
    """List detected technologies (and per-asset links when --program given)."""
    database = _database(db)
    if program_id is not None:
        asset_ids = {a["id"] for a in database.list_network_assets(program_id)}
        for row in database.list_tech_assets():
            if row["asset_id"] in asset_ids:
                console.print(
                    f"asset {row['asset_id']:<6} {row['name']:<18} "
                    f"{row['category']:<10} v{row['version'] or '-':<10} "
                    f"{row['risk']}")
    else:
        for row in database.list_technologies(category=category):
            console.print(
                f"{row['id']:<6} {row['name']:<18} {row['category']:<10} "
                f"v{row['version'] or '-':<10} conf={row['confidence']} "
                f"{row['risk']}")
    _close(database)


@click.group()
def kb() -> None:
    """Research knowledge base: notes, payloads, methods (spec 17)."""


@kb.command("add")
@click.option("--kind", default="note")
@click.option("--title", required=True)
@click.option("--body", default="")
@click.option("--body-file", "body_file", default=None)
@click.option("--tags", default="")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--finding-id", type=int, default=None)
@click.option("--asset-id", type=int, default=None)
@click.option("--evidence-id", type=int, default=None)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def kb_add(kind: str, title: str, body: str, body_file: str | None,
           tags: str, program_id: int | None, finding_id: int | None,
           asset_id: int | None, evidence_id: int | None, config: str,
           db: str) -> None:
    """Create a knowledge-base entry (encrypted at rest when configured)."""
    from ..core.config import load_config
    from ..platform.intel import KBStore
    database = _database(db)
    cfg = load_config(config).model_dump()
    if body_file:
        body = Path(body_file).read_text(encoding="utf-8")
    tag_list = [t for t in tags.split(",") if t]
    entry = KBStore.for_program(database, program_id or 0, cfg).add(
        kind, title, body, tags=tag_list, program_id=program_id,
        finding_id=finding_id, asset_id=asset_id, evidence_id=evidence_id)
    console.print(json.dumps(entry, indent=2, default=str))
    _close(database)


@kb.command("list")
@click.option("--kind", default=None)
@click.option("--tag", default=None)
@click.option("--program", "program_id", type=int, default=None)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def kb_list(kind: str | None, tag: str | None, program_id: int | None,
            config: str, db: str) -> None:
    """List knowledge-base entries."""
    from ..core.config import load_config
    from ..platform.intel import KBStore
    database = _database(db)
    cfg = load_config(config).model_dump()
    for row in KBStore.for_program(database, program_id or 0, cfg).list(
            kind=kind, tag=tag, program_id=program_id):
        console.print(f"{row['id']:<6} {row['kind']:<10} {row['title']}")
    _close(database)


@kb.command("show")
@click.argument("entry_id", type=int)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def kb_show(entry_id: int, config: str, db: str) -> None:
    """Show one entry with links and attachments (body decrypted)."""
    from ..core.config import load_config
    from ..platform.intel import KBStore
    database = _database(db)
    cfg = load_config(config).model_dump()
    entry = KBStore.for_program(database, 0, cfg).get(entry_id)
    if entry is None:
        raise click.ClickException(f"entry {entry_id} not found")
    console.print(json.dumps(entry, indent=2, default=str))
    _close(database)


@kb.command("search")
@click.argument("query")
@click.option("--kind", default=None)
@click.option("--tag", default=None)
@click.option("--program", "program_id", type=int, default=None)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def kb_search(query: str, kind: str | None, tag: str | None,
              program_id: int | None, config: str, db: str) -> None:
    """Full-text search over decrypted entries."""
    from ..core.config import load_config
    from ..platform.intel import KBStore
    database = _database(db)
    cfg = load_config(config).model_dump()
    for row in (KBStore.for_program(database, program_id or 0, cfg).search(
            query, kind=kind, tag=tag, program_id=program_id) or []):
        console.print(f"{row['id']:<6} {row['kind']:<10} {row['title']}")
    _close(database)


@kb.command("link")
@click.argument("entry_id", type=int)
@click.option("--finding-id", type=int, default=None)
@click.option("--asset-id", type=int, default=None)
@click.option("--db", default="scanner.db")
def kb_link(entry_id: int, finding_id: int | None, asset_id: int | None,
            db: str) -> None:
    """Link an entry to a finding and/or asset."""
    database = _database(db)
    link_id = database.link_kb(entry_id, finding_id=finding_id,
                               asset_id=asset_id)
    console.print(f"linked entry {entry_id} (link {link_id})")
    _close(database)


@kb.command("export")
@click.option("--program", "program_id", type=int, default=0)
@click.option("--out", "out_dir", required=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def kb_export(program_id: int, out_dir: str, config: str, db: str) -> None:
    """Export the knowledge base to a JSON bundle."""
    from ..core.config import load_config
    from ..platform.intel import KBStore
    database = _database(db)
    cfg = load_config(config).model_dump()
    out = KBStore.for_program(database, program_id, cfg).export(out_dir)
    console.print(json.dumps(out, indent=2, default=str))
    _close(database)


@click.group()
def automation() -> None:
    """Automation workflow engine: run/list/logs/schedule (spec 18)."""


@automation.command("create")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--name", required=True)
@click.option("--steps", default="recon,assets,crawl,http,js,api,vuln,validate,report")
@click.option("--definition", "definition_file", default=None,
              help="JSON definition file (overrides --steps).")
@click.option("--db", default="scanner.db")
def automation_create(program_id: int, name: str, steps: str,
                      definition_file: str | None, db: str) -> None:
    """Create an automation workflow from a step list or JSON definition."""
    from ..platform.ops import AutomationEngine
    database = _database(db)
    if definition_file:
        definition = json.loads(Path(definition_file).read_text(
            encoding="utf-8"))
    else:
        definition = {"steps": [s for s in steps.split(",") if s]}
    try:
        wf = AutomationEngine.for_program(database, program_id).create_workflow(
            name, definition)
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc))
    console.print(json.dumps(wf, indent=2, default=str))
    _close(database)


@automation.command("run")
@click.option("--workflow", "workflow_id", type=int, required=True)
@click.option("--config", default="scanner/config.yaml")
@click.option("--no-resume", "resume", flag_value=False, default=True)
@click.option("--db", default="scanner.db")
def automation_run(workflow_id: int, config: str, resume: bool, db: str) -> None:
    """Execute a workflow's DAG unattended."""
    from ..core.config import load_config
    from ..platform.ops import AutomationEngine
    database = _database(db)
    wf = database.get_auto_workflow(workflow_id)
    if wf is None:
        raise click.ClickException(f"workflow {workflow_id} not found")
    cfg = load_config(config).model_dump()
    try:
        out = AutomationEngine.for_program(
            database, wf["program_id"], cfg).run(workflow_id, resume=resume)
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc))
    console.print(json.dumps(out, indent=2, default=str))
    _close(database)


@automation.command("list")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--db", default="scanner.db")
def automation_list(program_id: int | None, db: str) -> None:
    """List automation workflows."""
    database = _database(db)
    for row in database.list_auto_workflows(program_id):
        console.print(f"{row['id']:<6} {row['name']:<20} {row['status']:<8} "
                      f"steps={len(row['definition'].get('steps', []))}")
    _close(database)


@automation.command("logs")
@click.argument("run_id", type=int)
@click.option("--db", default="scanner.db")
def automation_logs(run_id: int, db: str) -> None:
    """Show step logs for a run."""
    database = _database(db)
    for st in database.list_auto_steps(run_id):
        console.print(f"step {st['id']:<4} {st['step']:<10} {st['status']:<8} "
                      f"attempts={st['attempts']} {json.dumps(st['output'])}")
    _close(database)


@automation.group("schedule")
def automation_schedule() -> None:
    """Manage workflow schedules."""


@automation_schedule.command("add")
@click.option("--workflow", "workflow_id", type=int, required=True)
@click.option("--cron", required=True)
@click.option("--disabled", "enabled", flag_value=False, default=True)
@click.option("--db", default="scanner.db")
def automation_schedule_add(workflow_id: int, cron: str, enabled: bool,
                            db: str) -> None:
    """Schedule a workflow with a cron expression."""
    database = _database(db)
    sid = database.create_auto_schedule(workflow_id, cron, enabled)
    console.print(f"scheduled workflow {workflow_id} (schedule {sid}) "
                  f"cron={cron} enabled={enabled}")
    _close(database)


@click.group()
def timeline() -> None:
    """Asset, network, and finding timelines."""


@timeline.command("list")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--limit", type=int, default=200)
@click.option("--db", default="scanner.db")
def timeline_list(program_id: int, asset: str | None, limit: int,
                  db: str) -> None:
    """List asset timeline events."""
    database = _database(db)
    for row in database.list_timeline(program_id, asset, limit):
        console.print(
            f"{row['created_at']} {row['asset_value']} {row['event']} "
            f"{row['old_value']} -> {row['new_value']} source={row['source']}"
        )
    _close(database)


@timeline.command("network")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--limit", type=int, default=200)
@click.option("--db", default="scanner.db")
def timeline_network(program_id: int, asset: str | None, limit: int,
                     db: str) -> None:
    """List network timeline events."""
    database = _database(db)
    for row in database.list_network_timeline(program_id, asset, limit):
        console.print(f"{row['created_at']} {row['asset_value']} {row['event']}")
    _close(database)


@timeline.command("finding")
@click.argument("finding_id", type=int)
@click.option("--db", default="scanner.db")
def timeline_finding(finding_id: int, db: str) -> None:
    """List finding workflow events."""
    database = _database(db)
    _finding_or_fail(database, finding_id)
    for row in database.list_finding_events(finding_id):
        console.print(f"{row['created_at']} {row['event']} {row['detail']}")
    _close(database)


@timeline.command("export")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--out", required=True)
@click.option("--db", default="scanner.db")
def timeline_export(program_id: int, out: str, db: str) -> None:
    """Export asset and network timelines as JSON."""
    database = _database(db)
    data = {
        "assets": database.list_timeline(program_id, limit=1000),
        "network": database.list_network_timeline(program_id, limit=1000),
    }
    Path(out).write_text(json.dumps(data, indent=2), encoding="utf-8")
    console.print(out)
    _close(database)


@click.group("attack-paths")
def attack_paths() -> None:
    """Derived relationship paths from findings to critical assets."""


def _paths_from(start: str, adjacency: dict[str, list[tuple[str, str]]],
                critical: set[str], max_depth: int) -> list[list[dict]]:
    found: list[list[dict]] = []

    def walk(node: str, path: list[dict], seen: set[str]) -> None:
        if len(path) >= max_depth:
            return
        for dst, relation in adjacency.get(node, []):
            if dst in seen:
                continue
            step = {"node": dst, "relation": relation}
            new_path = [*path, step]
            if dst in critical:
                found.append(new_path)
            walk(dst, new_path, seen | {dst})

    walk(start, [], {start})
    return found


@attack_paths.command("list")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--asset", default=None)
@click.option("--max-depth", type=int, default=4)
@click.option("--limit", type=int, default=50)
@click.option("--db", default="scanner.db")
def attack_paths_list(program_id: int, asset: str | None, max_depth: int,
                      limit: int, db: str) -> None:
    """List relationship paths that reach critical assets."""
    database = _database(db)
    relations = database.list_relations(program_id, limit=2000)
    adjacency: dict[str, list[tuple[str, str]]] = {}
    for row in relations:
        adjacency.setdefault(row["src_value"], []).append(
            (row["dst_value"], row["relation"]))
    critical = {
        row["value"] for row in database.list_targets(program_id)
        if int(row.get("criticality") or 0) >= 3
    }
    if asset:
        starts = [asset]
    else:
        starts = sorted({
            row["subdomain"] for row in database.list_findings(limit=1000)
            if row.get("program_id") == program_id
        })
    count = 0
    for start in starts:
        for path in _paths_from(start, adjacency, critical, max_depth):
            console.print(start + " -> " + " -> ".join(
                f"{step['node']} [{step['relation']}]" for step in path))
            count += 1
            if count >= limit:
                _close(database)
                return
    if not count:
        console.print("[yellow]no attack paths derived[/yellow]")
    _close(database)


@attack_paths.command("graph")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--out", required=True)
@click.option("--db", default="scanner.db")
def attack_paths_graph(program_id: int, out: str, db: str) -> None:
    """Write the asset relationship graph."""
    database = _database(db)
    graph = IntelStore.for_program(database, program_id).graph()
    Path(out).write_text(json.dumps(graph, indent=2), encoding="utf-8")
    console.print(out)
    _close(database)


@attack_paths.command("build")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--root", default=None, help="Root domain (optional)")
@click.option("--limit", type=int, default=50, help="Max paths to build")
@click.option("--max-depth", type=int, default=6, help="Max path depth")
@click.option("--persist/--no-persist", default=True, help="Persist to database")
@click.option("--export", default=None, help="Export directory for all formats")
@click.option("--format", "export_format", type=click.Choice(["json", "graphml", "dot", "cytoscape", "mermaid", "markdown"]), default="json")
@click.option("--db", default="scanner.db")
def attack_paths_build(program_id: int, root: str | None, limit: int,
                       max_depth: int, persist: bool, export: str | None,
                       export_format: str, db: str) -> None:
    """Build attack paths from intelligence data."""
    from ..platform.attack_paths import AttackPathBuilder, AttackPathExporter
    
    database = _database(db)
    builder = AttackPathBuilder.for_program(database, program_id)
    
    console.print(f"[cyan]Building attack paths for program {program_id}...[/cyan]")
    paths = builder.build(limit=limit, max_depth=max_depth)
    
    if not paths:
        console.print("[yellow]No attack paths found[/yellow]")
        _close(database)
        return
    
    console.print(f"[green]Found {len(paths)} attack paths[/green]")
    
    # Display top paths
    for i, path in enumerate(paths[:10], 1):
        score = path.get("score", 0)
        length = path.get("length", len(path.get("nodes", [])))
        source_type = path.get("source_type", "unknown")
        target_type = path.get("target_type", "unknown")
        console.print(f"  {i}. Score: {score:.2f} | Length: {length} | {source_type} -> {target_type}")
        # Show node chain
        node_labels = [n.get("label", n.get("id", "?")) for n in path.get("nodes", [])]
        console.print(f"     {' -> '.join(node_labels)}")
    
    if persist:
        console.print("[cyan]Persisting to database...[/cyan]")
        path_ids = builder.persist_paths(paths)
        console.print(f"[green]Persisted {len(path_ids)} paths to database[/green]")
    
    if export:
        console.print(f"[cyan]Exporting to {export}...[/cyan]")
        exporter = AttackPathExporter()
        exporter.add_paths(paths)
        files = exporter.export_all(export, prefix=f"attack_paths_program_{program_id}")
        for fmt, filepath in files.items():
            console.print(f"  {fmt}: {filepath}")
    
    _close(database)


@click.group()
def cloud() -> None:
    """Cloud and hosting infrastructure records."""


@cloud.command("list")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def cloud_list(program_id: int, db: str) -> None:
    """List observed cloud IP assets."""
    database = _database(db)
    for row in database.list_ip():
        if row.get("cloud"):
            console.print(
                f"{row['ip']:<16} cloud={row['cloud']} cdn={row['cdn'] or '-'} "
                f"org={row['org'] or '-'}"
            )
    _close(database)


@cloud.command("audit-aws")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--access-key", default=None, help="AWS access key (default: $AWS_ACCESS_KEY_ID)")
@click.option("--secret-key", default=None, help="AWS secret key (default: $AWS_SECRET_ACCESS_KEY)")
@click.option("--region", default="us-east-1")
@click.option("--session-token", default=None, help="AWS session token (default: $AWS_SESSION_TOKEN)")
def cloud_audit_aws(db: str, program_id: int, access_key: str | None,
                    secret_key: str | None, region: str,
                    session_token: str | None) -> None:
    """Credentialed read-only AWS IAM audit (GetAccountAuthorizationDetails)."""
    import asyncio
    import os

    from ..platform.vuln.cloud_audit import CloudIamAuditEngine

    access_key = access_key or os.environ.get("AWS_ACCESS_KEY_ID", "")
    secret_key = secret_key or os.environ.get("AWS_SECRET_ACCESS_KEY", "")
    session_token = session_token or os.environ.get("AWS_SESSION_TOKEN")
    if not access_key or not secret_key:
        raise click.ClickException(
            "AWS credentials required (--access-key/--secret-key or env vars)")
    database = _database(db)
    try:
        engine = CloudIamAuditEngine.for_program(database, program_id, {})
        out = asyncio.run(engine.collect_aws(access_key, secret_key, region,
                                             session_token))
        if out.get("error"):
            console.print(f"[red]{out['error']}[/red]")
            return
        promoted = engine.promote(out.get("findings") or [], "cloud-iam-aws")
        console.print(f"Principals analyzed: {out.get('principals', 0)}")
        console.print(f"Findings: {len(out.get('findings') or [])} "
                      f"(promoted: {promoted['count']})")
        for f in out.get("findings") or []:
            console.print(f"  [{f['severity']}] {f['title']}")
    finally:
        _close(database)


@cloud.command("audit-k8s")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--api-url", required=True, help="Kubernetes API base URL")
@click.option("--token", default=None, help="Bearer token (default: $K8S_TOKEN)")
def cloud_audit_k8s(db: str, program_id: int, api_url: str,
                    token: str | None) -> None:
    """Credentialed read-only Kubernetes RBAC audit (roles + bindings)."""
    import asyncio
    import os

    from ..platform.vuln.cloud_audit import CloudIamAuditEngine

    token = token or os.environ.get("K8S_TOKEN", "")
    if not token:
        raise click.ClickException("K8s bearer token required (--token or $K8S_TOKEN)")
    database = _database(db)
    try:
        engine = CloudIamAuditEngine.for_program(database, program_id, {})
        out = asyncio.run(engine.collect_k8s(api_url, token))
        if out.get("error") and not out.get("findings"):
            console.print(f"[red]{out['error']}[/red]")
            return
        promoted = engine.promote(out.get("findings") or [], "k8s-rbac")
        console.print(f"Roles analyzed: {out.get('roles', 0)} "
                      f"cluster roles: {out.get('cluster_roles', 0)}")
        console.print(f"Findings: {len(out.get('findings') or [])} "
                      f"(promoted: {promoted['count']})")
        for f in out.get("findings") or []:
            console.print(f"  [{f['severity']}] {f['title']}")
    finally:
        _close(database)


@cloud.command("audit-file")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--kind", type=click.Choice(["aws", "gcp", "azure", "k8s"]),
              required=True)
@click.option("--file", "path", required=True, type=click.Path(exists=True),
              help="Exported IAM/RBAC data (AWS XML, GCP/Azure/K8s JSON)")
def cloud_audit_file(db: str, program_id: int, kind: str, path: str) -> None:
    """Offline audit of an exported cloud IAM / K8s RBAC file."""
    from ..platform.vuln.cloud_audit import (
        CloudIamAuditEngine,
        analyze_aws_authorization_details,
        analyze_azure_assignments,
        analyze_gcp_bindings,
        analyze_k8s_rbac,
    )

    text = Path(path).read_text(encoding="utf-8", errors="replace")
    if kind == "aws":
        out = analyze_aws_authorization_details(text)
    elif kind == "gcp":
        out = analyze_gcp_bindings(json.loads(text))
    elif kind == "azure":
        out = analyze_azure_assignments(json.loads(text))
    else:
        doc = json.loads(text)
        items = doc.get("items") or []
        roles = [i for i in items if i.get("rules")]
        bindings = [i for i in items if i.get("roleRef")]
        crb = [b for b in bindings if b.get("kind") == "ClusterRoleBinding"]
        rb = [b for b in bindings if b.get("kind") != "ClusterRoleBinding"]
        cr = [r for r in roles if r.get("kind") == "ClusterRole"]
        r_only = [r for r in roles if r.get("kind") != "ClusterRole"]
        out = analyze_k8s_rbac(r_only, cr, rb, crb)
    database = _database(db)
    try:
        engine = CloudIamAuditEngine.for_program(database, program_id, {})
        promoted = engine.promote(out.get("findings") or [], f"cloud-{kind}-file")
        console.print(f"Findings: {len(out.get('findings') or [])} "
                      f"(promoted: {promoted['count']})")
        for f in out.get("findings") or []:
            console.print(f"  [{f['severity']}] {f['title']}")
    finally:
        _close(database)


@click.group()
def storage() -> None:
    """Storage and object-store assets."""


@storage.command("list")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def storage_list(program_id: int, db: str) -> None:
    """List storage-like targets and related findings."""
    database = _database(db)
    markers = ("s3", "blob", "storage", "bucket", "gcs")
    rows = [row for row in database.list_targets(program_id)
            if any(marker in str(row.get("value", "")).lower()
                   for marker in markers)]
    for row in rows:
        console.print(
            f"{row['id']:<6} {row['type']:<12} crit={row['criticality']:<3} "
            f"{row['value']}"
        )
    _close(database)


@click.group()
def graphql() -> None:
    """GraphQL endpoint candidates from stored API facts."""


@graphql.command("endpoints")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def graphql_endpoints(program_id: int, db: str) -> None:
    """List stored endpoints that look like GraphQL services."""
    database = _database(db)
    for row in database.list_api_endpoints(program_id):
        if "graphql" in str(row.get("path", "")).lower():
            console.print(
                f"{row['method']:<6} {row['path']} auth={row['auth']} "
                f"source={row['source']}"
            )
    _close(database)


@click.group()
def historical() -> None:
    """Historical URLs and change records."""


@historical.command("urls")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--job", "job_id", type=int, default=None)
@click.option("--source", default=None,
              help="Filter by source (for example crawl, gau, waybackurls, ffuf).")
@click.option("--limit", type=int, default=1000)
@click.option("--db", default="scanner.db")
def historical_urls(program_id: int, job_id: int | None, source: str | None,
                    limit: int, db: str) -> None:
    """List archived crawl URLs and engine-discovered web URLs."""
    database = _database(db)
    rows: list[dict] = []
    if job_id is not None:
        rows = [{**r, "source": r.get("source") or "crawl"}
                for r in database.list_crawl_urls(program_id, job_id)]
    else:
        rows = [{**r, "source": r.get("source") or "crawl"}
                for r in database.list_web_urls(program_id, limit=limit)]
        rows.extend(
            {**r, "source": r.get("source") or "crawl"}
            for r in database.list_crawl_urls(program_id, None))
    if source:
        wanted = source.lower()
        rows = [r for r in rows if str(r.get("source") or "").lower() == wanted]
    for row in rows[:limit]:
        console.print(
            f"{row.get('id', ''):<6} {row.get('status', ''):<4} "
            f"{str(row.get('source') or 'crawl'):<12} {row['url']}")
    _close(database)


@historical.command("changes")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--since", default=None)
@click.option("--db", default="scanner.db")
def historical_changes(program_id: int, since: str | None, db: str) -> None:
    """List asset changes since a timestamp."""
    database = _database(db)
    for row in IntelStore.for_program(database, program_id).changes(since):
        console.print(f"{row['created_at']} {row['asset_value']} {row['event']}")
    _close(database)


@click.group()
def dashboard() -> None:
    """Platform dashboard read-models and explainable risk score (spec 19)."""


@dashboard.command("pages")
@click.option("--role", default="admin")
def dashboard_pages(role: str) -> None:
    """List dashboard pages and whether the role may view them."""
    from ..reporting.dashboard import index
    for p in index(role):
        mark = "yes" if p["allowed"] else "no"
        console.print(f"{p['name']:<14} {p['title']:<16} allowed={mark}")


@dashboard.command("show")
@click.option("--program", "program_id", type=int, default=1)
@click.option("--page", "name", default="overview")
@click.option("--role", default="admin")
@click.option("--search", "search", default=None)
@click.option("--limit", type=int, default=None)
@click.option("--offset", type=int, default=0)
@click.option("--db", default="scanner.db")
def dashboard_show(program_id: int, name: str, role: str, search: str | None,
                   limit: int | None, offset: int, db: str) -> None:
    """Render a dashboard page read model as JSON."""
    from ..reporting.dashboard import page as dash_page
    database = _database(db)
    try:
        model = dash_page(database, program_id, name, role,
                          search=search, limit=limit, offset=offset)
    except PermissionError as exc:
        _close(database)
        raise click.ClickException(str(exc))
    except KeyError as exc:
        _close(database)
        raise click.ClickException(str(exc))
    console.print_json(json.dumps(model, default=str))
    _close(database)


@dashboard.command("risk")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def dashboard_risk(program_id: int, db: str) -> None:
    """Show the explainable program risk score and its factors."""
    from ..reporting.dashboard import risk_score
    database = _database(db)
    rs = risk_score(database, program_id)
    console.print(f"program {program_id} risk={rs.score} level={rs.level}")
    for f in rs.factors:
        console.print(f"  {f['factor']}: +{f['points']} {f['detail']}")
    _close(database)


@click.group()
def analytics() -> None:
    """Reporting & analytics: aggregates, trends, and exports (spec 20)."""


@analytics.command("summary")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--start", default=None)
@click.option("--end", default=None)
@click.option("--db", default="scanner.db")
def analytics_summary(program_id: int, start: str | None, end: str | None,
                      db: str) -> None:
    """Aggregate metrics and print a summary (also stores daily rows)."""
    from ..reporting.analytics import AnalyticsEngine
    database = _database(db)
    engine = AnalyticsEngine.for_program(database, program_id)
    engine.aggregate(program_id)
    summary = engine.summary(program_id, start, end)
    console.print_json(json.dumps(summary, default=str))
    _close(database)


@analytics.command("trend")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--metric", type=click.Choice(
    ["assets", "findings", "confirmed", "risk_score"]), default="risk_score")
@click.option("--start", default=None)
@click.option("--end", default=None)
@click.option("--db", default="scanner.db")
def analytics_trend(program_id: int, metric: str, start: str | None,
                    end: str | None, db: str) -> None:
    """Print a time series for one metric."""
    from ..reporting.analytics import AnalyticsEngine
    database = _database(db)
    engine = AnalyticsEngine.for_program(database, program_id)
    if not database.list_analytics_daily(program_id, start, end):
        engine.aggregate(program_id)
    trend = engine.trend(program_id, metric, start, end)
    for point in trend["series"]:
        console.print(f"{point['date']} {point['value']}")
    _close(database)


@analytics.command("export")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--format", "fmt", type=click.Choice(["json", "csv"]),
              default="json")
@click.option("--start", default=None)
@click.option("--end", default=None)
@click.option("--out", "out", default=None)
@click.option("--db", default="scanner.db")
def analytics_export(program_id: int, fmt: str, start: str | None,
                     end: str | None, out: str | None, db: str) -> None:
    """Export analytics as JSON or CSV to stdout or a file."""
    from ..reporting.analytics import AnalyticsEngine
    database = _database(db)
    engine = AnalyticsEngine.for_program(database, program_id)
    if not database.list_analytics_daily(program_id, start, end):
        engine.aggregate(program_id)
    payload = engine.export(program_id, fmt, start, end)
    if out:
        Path(out).write_text(payload, encoding="utf-8")
        console.print(f"wrote {out}")
    else:
        console.print(payload)
    _close(database)


@click.group()
def quality() -> None:
    """Security & quality controls self-audit, retention, legal hold (spec 21)."""


@quality.command("audit")
@click.option("--program", "program_id", type=int, default=1)
@click.option("--config", "config_path", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def quality_audit(program_id: int, config_path: str, db: str) -> None:
    """Run the controls-matrix self-audit and print pass/fail per control."""
    from ..core.config import load_config
    from ..platform.vuln import SecurityQualityAudit
    database = _database(db)
    cfg = load_config(config_path)
    report = SecurityQualityAudit.for_program(
        database, program_id, cfg).run()
    for c in report["controls"]:
        mark = "PASS" if c["status"] == "pass" else "FAIL"
        console.print(f"[{mark}] {c['area']:<12} {c['control']:<18} {c['detail']}")
    console.print(f"overall={'PASS' if report['ok'] else 'FAIL'}")
    _close(database)


@quality.command("retention")
@click.option("--days", type=int, required=True)
@click.option("--no-hold", "legal_hold", flag_value=False, default=True)
@click.option("--db", default="scanner.db")
def quality_retention(days: int, legal_hold: bool, db: str) -> None:
    """Purge data older than N days, honoring legal holds unless --no-hold."""
    from ..platform.vuln import RetentionEngine
    database = _database(db)
    result = RetentionEngine(database).purge(days, legal_hold=legal_hold)
    console.print_json(json.dumps(result, default=str))
    _close(database)


@quality.command("hold")
@click.argument("action", type=click.Choice(["add", "list", "remove"]))
@click.option("--program", "program_id", type=int, default=None)
@click.option("--asset", "asset_value", default=None)
@click.option("--reason", default="")
@click.option("--hold-id", "hold_id", type=int, default=None)
@click.option("--db", default="scanner.db")
def quality_hold(action: str, program_id: int | None, asset_value: str | None,
                 reason: str, hold_id: int | None, db: str) -> None:
    """Manage legal holds: add/list/remove (a held program is never purged)."""
    database = _database(db)
    if action == "add":
        if program_id is None:
            _close(database)
            raise click.ClickException("--program is required for add")
        hid = database.add_legal_hold(program_id, reason, asset_value)
        console.print(f"hold {hid} added")
    elif action == "list":
        for h in database.list_legal_holds(program_id):
            console.print(
                f"{h['id']:<5} program={h['program_id']} "
                f"asset={h['asset_value'] or '-'} reason={h['reason']} "
                f"released={h['released_at'] or '-'} "
                f"by={h['released_by'] or '-'}")
    else:
        if hold_id is None:
            _close(database)
            raise click.ClickException("--hold-id is required for remove")
        ok = database.remove_legal_hold(hold_id, released_by="cli")
        console.print(f"hold {hold_id} removed" if ok else "not found")
    _close(database)


@click.group()
def parameters() -> None:
    """Parameter intelligence: collect, classify, and prioritise (phase 1)."""


@parameters.command("collect")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--config", "config_path", default="scanner/config.yaml")
@click.option("--db", default="scanner.db")
def parameters_collect(program_id: int, config_path: str, db: str) -> None:
    """Collect and classify parameters from existing crawl/API/JS records."""
    from ..core.config import load_config
    from ..platform.intel import ParameterIntelligenceEngine
    database = _database(db)
    try:
        cfg = load_config(config_path).model_dump()
        engine = ParameterIntelligenceEngine.for_program(database, program_id, cfg)
        result = engine.run()
        console.print_json(json.dumps(result, default=str))
    finally:
        _close(database)


@parameters.command("list")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--risk", default=None)
@click.option("--location", default=None)
@click.option("--category", default=None)
@click.option("--db", default="scanner.db")
def parameters_list(program_id: int, risk: str | None, location: str | None,
                    category: str | None, db: str) -> None:
    """List stored parameters (filter by risk/location/category)."""
    database = _database(db)
    try:
        rows = database.list_parameter_intel(
            program_id, risk=risk, location=location, category=category)
        for r in rows:
            console.print(
                f"{r['risk']:<7} {r['category']:<10} {r['location']:<7} "
                f"{r['method']:<5} {r['name']:<20} {r['endpoint']}")
    finally:
        _close(database)


@parameters.command("raw")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--source", default=None,
              help="Filter by source (for example gau, waybackurls, ffuf).")
@click.option("--limit", type=int, default=1000)
@click.option("--db", default="scanner.db")
def parameters_raw(program_id: int, source: str | None, limit: int,
                   db: str) -> None:
    """List raw web parameters discovered by engines and crawling."""
    database = _database(db)
    try:
        rows = database.list_web_parameters(program_id, limit=limit)
        if source:
            wanted = source.lower()
            rows = [r for r in rows
                    if str(r.get("source") or "").lower() == wanted]
        for r in rows:
            console.print(
                f"{str(r.get('source') or '-'):<12} "
                f"{str(r.get('location') or ''):<7} "
                f"{str(r.get('method') or ''):<5} {str(r.get('name') or ''):<20} "
                f"{r.get('url') or ''}")
    finally:
        _close(database)


@parameters.command("dangerous")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def parameters_dangerous(program_id: int, db: str) -> None:
    """List high-risk (dangerous) parameters only."""
    database = _database(db)
    try:
        rows = database.list_parameter_intel(program_id, risk="high")
        for r in rows:
            console.print(
                f"{r['category']:<10} {r['name']:<20} {r['endpoint']}")
    finally:
        _close(database)


@parameters.command("stats")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def parameters_stats(program_id: int, db: str) -> None:
    """Show parameter counts by risk, category, and location."""
    database = _database(db)
    try:
        console.print_json(json.dumps(
            database.parameter_intel_stats(program_id), default=str))
    finally:
        _close(database)


@parameters.command("export")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--out", "out_dir", default=None)
@click.option("--db", default="scanner.db")
def parameters_export(program_id: int, out_dir: str | None, db: str) -> None:
    """Write a parameter intelligence report (JSON + Markdown)."""
    from ..reporting.report import Report
    database = _database(db)
    try:
        paths = Report(out_dir or "reports").save_parameter_report(
            database, program_id, out_dir)
        console.print_json(json.dumps(paths, default=str))
    finally:
        _close(database)


@click.group("auth-profile")
def auth_profile() -> None:
    """Authentication profile management and testing."""


@auth_profile.command("create")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--name", required=True)
@click.option("--type", "auth_type", type=click.Choice(["cookie", "header", "bearer", "form", "oauth", "mfa"]), default="cookie")
@click.option("--value", required=True, help="JSON string with auth data (cookies, headers, tokens, etc.)")
@click.option("--refresh-url", default=None)
@click.option("--refresh-method", default="POST")
@click.option("--refresh-body", default=None)
@click.option("--refresh-headers", default=None)
def auth_profile_create(db: str, program_id: int, name: str, auth_type: str,
                value: str, refresh_url: str | None, refresh_method: str,
                refresh_body: str | None, refresh_headers: str | None) -> None:
    """Create an authentication profile."""
    import json
    database = _database(db)
    try:
        profile_id = database.create_auth_profile(
            program_id=program_id,
            name=name,
            auth_type=auth_type,
            credentials=json.loads(value),
            refresh_url=refresh_url,
            refresh_method=refresh_method,
            refresh_body=json.loads(refresh_body) if refresh_body else None,
            refresh_headers=json.loads(refresh_headers) if refresh_headers else None,
        )
        console.print(f"Created auth profile {profile_id}: {name}")
    except json.JSONDecodeError as e:
        console.print(f"[red]Invalid JSON: {e}[/red]")
    finally:
        _close(database)


@auth_profile.command("create-disposable")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--base-url", required=True,
              help="App base or entry URL to probe for login/register forms.")
@click.option("--entry", "entries", multiple=True,
              help="Extra app-entry candidate URL to probe first (repeatable).")
@click.option("--login-url", default=None)
@click.option("--register-url", default=None)
@click.option("--username", default=None)
@click.option("--password", default=None)
@click.option("--name", default="disposable-test")
@click.option("--insecure", is_flag=True,
              help="Disable TLS certificate verification for probing requests.")
def auth_profile_create_disposable(db: str, program_id: int, base_url: str,
                                   entries: tuple, login_url: str | None,
                                   register_url: str | None, username: str | None,
                                   password: str | None, name: str,
                                   insecure: bool) -> None:
    """Create (or reuse) a disposable test identity for a program."""
    import asyncio

    from ..core.scope import ProgramScope
    from ..platform.auth.identity import IdentityPool
    database = _database(db)
    try:
        try:
            scope = ProgramScope.from_rules(
                database.list_scope_rules(program_id))
        except Exception:
            scope = None
        pool = IdentityPool(database, program_id)
        ident = asyncio.run(pool.ensure_disposable_identity(
            base_url, scope=scope, login_url=login_url,
            register_url=register_url, username=username, password=password,
            entry_candidates=list(entries) or None, verify=not insecure,
            name=name))
        if ident is None:
            console.print("[red]No disposable identity created: no usable "
                          "login/register form found in scope.[/red]")
            return
        console.print_json(json.dumps({
            "name": ident.name, "username": ident.user_ref or "",
            "source": ident.source, "profile_id": ident.profile_id,
            "role": ident.role, "has_auth": ident.has_auth,
            "cookies": sorted((ident.cookies or {}).keys()),
            "login_url": (ident.metadata or {}).get("login_url", ""),
            "disposable": True,
        }, default=str))
    finally:
        _close(database)


@auth_profile.command("list")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
def auth_profile_list(db: str, program_id: int) -> None:
    """List authentication profiles for a program."""
    database = _database(db)
    try:
        rows = database.list_auth_profiles(program_id)
        for r in rows:
            console.print(f"{r['id']:<5} {r['name']:<20} {r['auth_type']:<10} active={r['is_active']}")
    finally:
        _close(database)


@auth_profile.command("get")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--id", "profile_id", type=int, required=True)
def auth_profile_get(db: str, program_id: int, profile_id: int) -> None:
    """Get authentication profile details."""
    database = _database(db)
    try:
        row = database.get_auth_profile(program_id, profile_id)
        if row:
            console.print_json(json.dumps(row, default=str))
        else:
            console.print("[red]Profile not found[/red]")
    finally:
        _close(database)


@auth_profile.command("update")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--id", "profile_id", type=int, required=True)
@click.option("--name", default=None)
@click.option("--value", default=None)
@click.option("--active", type=bool, default=None)
@click.option("--refresh-url", default=None)
@click.option("--refresh-method", default=None)
@click.option("--refresh-body", default=None)
@click.option("--refresh-headers", default=None)
def auth_profile_update(db: str, program_id: int, profile_id: int, name: str | None,
                value: str | None, active: bool | None, refresh_url: str | None,
                refresh_method: str | None, refresh_body: str | None,
                refresh_headers: str | None) -> None:
    """Update an authentication profile."""
    import json
    database = _database(db)
    try:
        updates: dict[str, Any] = {}
        if name is not None:
            updates["name"] = name
        if value is not None:
            updates["credentials"] = json.loads(value)
        if active is not None:
            updates["is_active"] = active
        if refresh_url is not None:
            updates["refresh_url"] = refresh_url
        if refresh_method is not None:
            updates["refresh_method"] = refresh_method
        if refresh_body is not None:
            updates["refresh_body"] = json.loads(refresh_body)
        if refresh_headers is not None:
            updates["refresh_headers"] = json.loads(refresh_headers)

        ok = database.update_auth_profile(program_id, profile_id, **updates)
        console.print("Updated" if ok else "Not found")
    except json.JSONDecodeError as e:
        console.print(f"[red]Invalid JSON: {e}[/red]")
    finally:
        _close(database)


@auth_profile.command("delete")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--id", "profile_id", type=int, required=True)
def auth_profile_delete(db: str, program_id: int, profile_id: int) -> None:
    """Delete an authentication profile."""
    database = _database(db)
    try:
        ok = database.delete_auth_profile(program_id, profile_id)
        console.print("Deleted" if ok else "Not found")
    finally:
        _close(database)


@click.group()
def baseline() -> None:
    """Baseline capture and differential analysis."""


@baseline.command("capture")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--auth-profile", "auth_profile_id", type=int, default=None)
@click.option("--url", multiple=True, help="URLs to capture (can be repeated)")
@click.option("--crawl", is_flag=True, help="Capture from crawl engine")
@click.option("--max-urls", type=int, default=100)
def baseline_capture(db: str, program_id: int, auth_profile_id: int | None,
                     url: tuple[str], crawl: bool, max_urls: int) -> None:
    """Capture baseline responses for endpoints."""
    from ..platform.crawl.engine import CrawlEngine
    from ..platform.differential.engine import BaselineCapture as BaselineEngine

    database = _database(db)
    try:
        engine = BaselineEngine(database, program_id, auth_profile_id)

        if crawl:
            crawl_engine = CrawlEngine.for_program(database, program_id)
            import asyncio
            baselines = asyncio.run(engine.capture_crawl(crawl_engine, max_urls))
        elif url:
            import asyncio
            baselines = []
            for u in url:
                try:
                    bl = asyncio.run(engine.capture_endpoint(u))
                    baselines.append(bl)
                except Exception as e:
                    console.print(f"[red]Failed {u}: {e}[/red]")
        else:
            console.print("[red]Either --url or --crawl required[/red]")
            return

        console.print(f"Captured {len(baselines)} baselines")
        for b in baselines:
            console.print(f"  {b.method} {b.url} -> {b.status_code} ({b.body_size}B, {b.response_time_ms:.0f}ms)")

    finally:
        _close(database)


@baseline.command("diff")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--auth-profile", "auth_profile_id", type=int, default=None)
@click.option("--since", default=None, help="ISO timestamp to compare against")
@click.option("--url", multiple=True, help="Specific URLs to diff")
def baseline_diff(db: str, program_id: int, auth_profile_id: int | None,
                  since: str | None, url: tuple[str]) -> None:
    """Compare current responses against stored baselines."""
    from ..platform.differential.engine import BaselineCapture as BaselineEngine
    from ..platform.differential.engine import DiffEngine

    database = _database(db)
    try:
        diff_engine = DiffEngine(database, program_id)
        capture_engine = BaselineEngine(database, program_id, auth_profile_id)

        baselines = diff_engine.load_baselines(auth_profile_id, since)

        if url:
            baselines = [b for b in baselines if b.url in url]

        if not baselines:
            console.print("[yellow]No baselines found[/yellow]")
            return

        import asyncio
        current = []
        for b in baselines:
            try:
                c = asyncio.run(capture_engine.capture_endpoint(
                    b.url, b.method, headers=b.request_headers, body=b.request_body))
                current.append(c)
            except Exception as e:
                console.print(f"[red]Failed to capture {b.url}: {e}[/red]")

        results = diff_engine.compare_all(baselines, current)

        changed = [r for r in results if r.changed]
        console.print(f"Compared {len(results)} endpoints, {len(changed)} changed")

        for r in changed:
            severity_color = {
                "critical": "red", "high": "red", "medium": "yellow", "low": "blue"
            }.get(r.severity, "white")
            console.print(f"  [{severity_color}]{r.severity.upper()}[/{severity_color}] "
                          f"{r.method} {r.url}")
            for change_type, details in r.changes.items():
                console.print(f"    {change_type}: {details}")

    finally:
        _close(database)


@baseline.command("drift")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--auth-profile", "auth_profile_id", type=int, default=None)
@click.option("--timing-threshold", type=float, default=3.0)
def baseline_drift(db: str, program_id: int, auth_profile_id: int | None,
                   timing_threshold: float) -> None:
    """Detect behavioral drift in baseline data."""
    from ..platform.differential.engine import BehavioralDriftDetector, DiffEngine

    database = _database(db)
    try:
        diff_engine = DiffEngine(database, program_id)
        drift = BehavioralDriftDetector(database, program_id)

        baselines = diff_engine.load_baselines(auth_profile_id)

        console.print(f"Analyzing {len(baselines)} baselines for drift...")

        timing_anomalies = drift.analyze_timing(baselines, timing_threshold)
        status_anomalies = drift.analyze_status_codes(baselines)
        body_anomalies = drift.analyze_body_changes(baselines)

        if timing_anomalies:
            console.print(f"[red]Timing anomalies: {len(timing_anomalies)}[/red]")
            for a in timing_anomalies[:10]:
                console.print(f"  {a['method']} {a['url']} z={a['z_score']:.2f} "
                              f"(value={a['value']:.0f}ms, mean={a['mean']:.0f}ms)")

        if status_anomalies:
            console.print(f"[yellow]Status anomalies: {len(status_anomalies)}[/yellow]")
            for a in status_anomalies[:10]:
                console.print(f"  {a['method']} {a['url']} status={a['status']} "
                              f"rate={a['rate']:.2%}")

        if body_anomalies:
            console.print(f"[blue]Body variations: {len(body_anomalies)}[/blue]")
            for a in body_anomalies[:10]:
                console.print(f"  {a['method']} {a['url']} "
                              f"unique_hashes={a['unique_hashes']}")

        if not (timing_anomalies or status_anomalies or body_anomalies):
            console.print("[green]No drift detected[/green]")

    finally:
        _close(database)


@baseline.command("regression")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--auth-profile", "auth_profile_id", type=int, default=None)
@click.option("--finding-ids", default="", help="Comma-separated finding IDs")
@click.option("--since", default=None, help="Only regress findings since ISO timestamp")
def baseline_regression(db: str, program_id: int, auth_profile_id: int | None,
                        finding_ids: str, since: str | None) -> None:
    """Run regression tests against stored findings."""
    from ..platform.differential.engine import DiffEngine, RegressionTestRunner

    database = _database(db)
    try:
        fid_list = [int(x) for x in finding_ids.split(",") if x.strip()] if finding_ids else None

        diff_engine = DiffEngine(database, program_id)
        regression = RegressionTestRunner(database, program_id)

        baselines = diff_engine.load_baselines(auth_profile_id)
        payloads = regression.get_finding_payloads(fid_list)

        if since:
            payloads = [p for p in payloads if p.get("created_at", "") >= since]

        import asyncio
        results = asyncio.run(regression.run_regression(baselines, payloads))

        regressed = [r for r in results if r.get("regressed")]
        console.print(f"Tested {len(results)} findings, {len(regressed)} regressed")

        for r in regressed:
            severity_color = {
                "critical": "red", "high": "red", "medium": "yellow", "low": "blue"
            }.get(r.get("severity", "none"), "white")
            console.print(f"  [{severity_color}]{r.get('severity', '?').upper()}[/{severity_color}] "
                          f"Finding {r['finding_id']}: {r['target']}")

    finally:
        _close(database)


@click.group("oob")
def oob() -> None:
    """Out-of-band (OOB) detection for blind vulnerabilities."""


@oob.command("server")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--domain", required=True, help="Callback domain (e.g., oob.example.com)")
@click.option("--port", type=int, default=80, help="Callback port")
@click.option("--host", default="0.0.0.0", help="Server bind host")
@click.option("--server-port", type=int, default=8080, help="Server listen port")
@click.option("--duration", type=int, default=0, help="Run duration in seconds (0 = infinite)")
def oob_server(db: str, program_id: int, domain: str, port: int,
               host: str, server_port: int, duration: int) -> None:
    """Start OOB callback server."""
    from ..platform.oob.engine import OOBManager
    database = _database(db)
    try:
        manager = OOBManager(database, program_id, domain, port)
        manager.start_server(host, server_port)
        console.print(f"[green]OOB server started on {host}:{server_port}[/green]")
        console.print(f"Callback URL: http://{domain}:{port}")
        console.print("Press Ctrl+C to stop...")

        import time
        if duration > 0:
            time.sleep(duration)
        else:
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                pass

        results = manager.get_results()
        console.print("\n[bold]Results:[/bold]")
        console.print(f"  Total interactions: {results['total_interactions']}")
        console.print(f"  Matched callbacks: {results['matched_callbacks']}")
        console.print(f"  Vulnerable payloads: {results['vulnerable_payloads']}")

        manager.stop_server()
        console.print("[yellow]Server stopped[/yellow]")

    finally:
        _close(database)


@oob.command("generate")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--domain", required=True, help="Callback domain")
@click.option("--port", type=int, default=80, help="Callback port")
@click.option("--type", "payload_type", default="all", help="Payload type (ssti, ssrf, xxe, rce, xss, sqli, deserialization, all)")
@click.option("--target-url", help="Target URL for context")
@click.option("--parameter", help="Parameter name for context")
@click.option("--output", type=click.Path(), help="Output file (JSON)")
def oob_generate(db: str, program_id: int, domain: str, port: int,
                 payload_type: str, target_url: str | None, parameter: str | None,
                 output: str | None) -> None:
    """Generate blind payloads with OOB callbacks."""
    from ..platform.oob.engine import BlindPayloadGenerator
    generator = BlindPayloadGenerator(domain, port)

    types = [payload_type] if payload_type != "all" else [
        "ssti", "ssrf", "xxe", "rce", "xss", "sqli", "deserialization"
    ]

    all_payloads = {}
    for ptype in types:
        method = getattr(generator, f"generate_{ptype}_payloads", None)
        if method:
            all_payloads[ptype] = method(_random_id())

    console.print_json(json.dumps(all_payloads, indent=2))

    if output:
        Path(output).write_text(json.dumps(all_payloads, indent=2))
        console.print(f"[green]Saved to {output}[/green]")


@oob.command("inject")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--domain", required=True, help="Callback domain")
@click.option("--port", type=int, default=80, help="Callback port")
@click.option("--url", "target_url", required=True, help="Target URL")
@click.option("--param", "parameter", required=True, help="Parameter to inject")
@click.option("--types", default="all", help="Comma-separated payload types")
@click.option("--start-server/--no-start-server", default=True)
@click.option("--server-host", default="0.0.0.0")
@click.option("--server-port", type=int, default=8080)
@click.option("--dns-port", type=int, default=None,
              help="Also listen for DNS callbacks on this UDP port")
@click.option("--smtp-port", type=int, default=None,
              help="Also listen for SMTP callbacks on this TCP port")
@click.option("--duration", type=int, default=60, help="Seconds to wait for callbacks")
def oob_inject(db: str, program_id: int, domain: str, port: int,
               target_url: str, parameter: str, types: str,
               start_server: bool, server_host: str, server_port: int,
               dns_port: int | None, smtp_port: int | None,
               duration: int) -> None:
    """Inject blind payloads and wait for callbacks."""
    from ..platform.oob.engine import OOBManager
    database = _database(db)
    try:
        manager = OOBManager(database, program_id, domain, port)

        if start_server:
            manager.start_server(server_host, server_port,
                                 dns_port=dns_port, smtp_port=smtp_port)

        payload_types = [t.strip() for t in types.split(",")] if types != "all" else None
        injected = manager.inject_payloads_for_target(target_url, parameter, payload_types)

        console.print(f"Injected {len(injected)} payloads")
        for p in injected:
            console.print(f"  [{p.payload_type}] {p.context.get('name', 'unknown')}: {p.payload[:80]}...")

        if start_server:
            console.print(f"Waiting {duration}s for callbacks...")
            import time
            time.sleep(duration)

            results = manager.get_results()
            console.print("\n[bold]Results:[/bold]")
            console.print(f"  Total interactions: {results['total_interactions']}")
            console.print(f"  Matched callbacks: {results['matched_callbacks']}")
            console.print(f"  Vulnerable payloads: {results['vulnerable_payloads']}")

            for detail in results['details']:
                if detail['matched']:
                    p = detail['payload']
                    c = detail['correlation']
                    console.print(f"  [green]VULNERABLE[/green] {p.payload_type} on {c['target']} param={c['parameter']} (latency: {c['latency_seconds']:.1f}s)")

            manager.stop_server()
        else:
            console.print("[yellow]Server not started. Use 'oob server' to listen for callbacks.[/yellow]")

    finally:
        _close(database)


@oob.command("check")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--domain", required=True, help="Callback domain")
@click.option("--port", type=int, default=80, help="Callback port")
@click.option("--payload-id", help="Specific payload ID to check")
def oob_check(db: str, program_id: int, domain: str, port: int, payload_id: str | None) -> None:
    """Check for OOB callbacks."""
    from ..platform.oob.engine import OOBManager
    database = _database(db)
    try:
        manager = OOBManager(database, program_id, domain, port)
        results = manager.check_callbacks(payload_id)

        for r in results:
            if r['matched']:
                p = r['payload']
                c = r['correlation']
                console.print(f"[green]MATCHED[/green] {p.payload_type} id={p.id}")
                console.print(f"  Target: {c['target']}")
                console.print(f"  Parameter: {c['parameter']}")
                console.print(f"  Injected: {c['injected_at']}")
                console.print(f"  Received: {c['received_at']}")
                console.print(f"  Latency: {c['latency_seconds']:.1f}s")
            else:
                i = r['interaction']
                console.print(f"[yellow]UNMATCHED[/yellow] {i.interaction_type} from {i.source_ip} id={i.id}")
                console.print(f"  Payload ID: {i.payload_id or 'none'}")
                console.print(f"  Reason: {r['reason']}")

    finally:
        _close(database)


@oob.command("doctor")
@click.option("--host", default="127.0.0.1",
              help="Bind host for the loopback self-test")
def oob_doctor(host: str) -> None:
    """Loopback self-test of HTTP/DNS/SMTP callback listeners."""
    from ..platform.oob.engine import oob_doctor as _doctor

    result = _doctor(host)
    for check in result["checks"]:
        mark = "[green]OK[/green]" if check["ok"] else "[red]FAIL[/red]"
        console.print(f"{mark} {check['channel']}: {check.get('hint') or 'passed'}")
    console.print(result["hint"])
    if not result["ok"]:
        raise click.ClickException("OOB doctor found channel failures")


@findings.command("import")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--file", "path", required=True, type=click.Path(exists=True),
              help="Findings JSON, JSONL, or SARIF file from another tool")
def findings_import(db: str, program_id: int, path: str) -> None:
    """Import external findings (JSON/JSONL/SARIF) into the program."""
    from ..platform.ops.plugins import import_findings

    database = _database(db)
    try:
        out = import_findings(database, program_id, path)
        console.print(f"Imported {out['count']} finding(s) from {path}")
        for item in out["imported"]:
            console.print(f"  [{item['severity']}] #{item['finding_id']} "
                          f"{item['title']}")
    finally:
        _close(database)


@click.group("protocol")
def protocol() -> None:
    """SAML/OAuth protocol analysis and probes (strict-oracle)."""


@protocol.command("saml-analyze")
@click.option("--file", "path", required=True, type=click.Path(exists=True),
              help="SAMLResponse file (XML or base64)")
def protocol_saml_analyze(path: str) -> None:
    """Offline static analysis of a captured SAMLResponse."""
    from ..platform.vuln.saml_oauth import SamlProbeEngine, analyze_saml_response

    text = Path(path).read_text(encoding="utf-8", errors="replace").strip()
    xml = SamlProbeEngine._coerce_xml(text) or text
    console.print_json(json.dumps(analyze_saml_response(xml), default=str))


@protocol.command("saml-probe")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--acs-url", required=True, help="SAML ACS endpoint URL")
@click.option("--legit-file", required=True, type=click.Path(exists=True),
              help="Captured legitimate SAMLResponse (XML or base64)")
@click.option("--attacker-nameid", default="attacker@evil.test")
@click.option("--yes-authorized", is_flag=True,
              help="Confirm authorization to send forged SAMLResponses")
def protocol_saml_probe(db: str, program_id: int, acs_url: str,
                        legit_file: str, attacker_nameid: str,
                        yes_authorized: bool) -> None:
    """Send XSW/tamper variants to an ACS endpoint (authorized targets only)."""
    import asyncio

    from ..platform.vuln.saml_oauth import SamlProbeEngine

    legit = Path(legit_file).read_text(encoding="utf-8", errors="replace")
    database = _database(db)
    try:
        engine = SamlProbeEngine.for_program(database, program_id, {})
        out = asyncio.run(engine.probe_variants(
            acs_url, legit, attacker_nameid=attacker_nameid,
            authorized=yes_authorized))
        console.print_json(json.dumps(out, default=str))
        if out.get("status") == "completed":
            promoted = engine.promote_candidates(out)
            console.print(f"Promoted candidates: {promoted['count']}")
    finally:
        _close(database)


@protocol.command("oauth-discovery")
@click.option("--issuer", required=True, help="OIDC issuer/base URL")
def protocol_oauth_discovery(issuer: str) -> None:
    """Fetch OIDC discovery document and report config weaknesses."""
    import asyncio

    from ..platform.vuln.saml_oauth import OAuthProbeEngine

    engine = OAuthProbeEngine()
    config = asyncio.run(engine.fetch_discovery(issuer))
    console.print_json(json.dumps(config, default=str))


@protocol.command("oauth-probe")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--auth-endpoint", required=True)
@click.option("--client-id", required=True)
@click.option("--redirect-uri", required=True,
              help="Registered redirect_uri for the client")
@click.option("--yes-authorized", is_flag=True,
              help="Confirm authorization to run flow-abuse probes")
def protocol_oauth_probe(db: str, program_id: int, auth_endpoint: str,
                         client_id: str, redirect_uri: str,
                         yes_authorized: bool) -> None:
    """redirect_uri/PKCE/state/implicit probes with Location-header oracles."""
    import asyncio

    from ..platform.vuln.saml_oauth import OAuthProbeEngine

    database = _database(db)
    try:
        engine = OAuthProbeEngine.for_program(database, program_id, {})
        out = asyncio.run(engine.probe_authorize(
            auth_endpoint, client_id, redirect_uri,
            authorized=yes_authorized))
        console.print_json(json.dumps(out, default=str))
        if out.get("status") == "completed":
            promoted = engine.promote_candidates(out)
            console.print(f"Promoted candidates: {promoted['count']}")
    finally:
        _close(database)


@protocol.command("token-analyze")
@click.argument("token")
def protocol_token_analyze(token: str) -> None:
    """Offline JWT/id_token review (alg, kid, claims)."""
    from ..platform.vuln.saml_oauth import analyze_id_token

    console.print_json(json.dumps(analyze_id_token(token), default=str))


@click.group("evasion")
def evasion() -> None:
    """WAF evasion testing framework."""


@evasion.command("profiles")
def evasion_profiles() -> None:
    """List built-in evasion profiles."""
    from ..platform.evasion.engine import BUILTIN_EVASION_PROFILES
    for name, profile in BUILTIN_EVASION_PROFILES.items():
        console.print(f"[bold]{name}[/bold]: {profile.description}")
        console.print(f"  Target WAFs: {[w.value for w in profile.target_wafs]}")
        console.print(f"  Mutations: {[m.value for m in profile.mutations]}")
        console.print(f"  Max attempts: {profile.max_attempts}")
        console.print(f"  Delay: {profile.delay_ms}ms")
        console.print()


@evasion.command("mutate")
@click.option("--payload", required=True, help="Base payload to mutate")
@click.option("--types", default="all", help="Comma-separated mutation types")
@click.option("--max-per-type", type=int, default=3)
@click.option("--iterative/--no-iterative", default=False)
@click.option("--depth", type=int, default=2)
def evasion_mutate(payload: str, types: str, max_per_type: int,
                   iterative: bool, depth: int) -> None:
    """Generate payload mutations."""
    from ..platform.evasion.engine import MutationType, PayloadMutator

    mutator = PayloadMutator()
    mutation_types = [MutationType[t.strip().upper()] for t in types.split(",")] if types != "all" else list(MutationType)

    if iterative:
        results = mutator.mutate_iterative(payload, mutation_types, depth)
    else:
        results = mutator.mutate(payload, mutation_types, max_per_type)

    console.print(f"Generated {len(results)} mutations for: {payload}")
    for r in results:
        console.print(f"  [{r.mutation_type.value}] {r.description}: {r.mutated[:100]}")


@evasion.command("detect")
@click.option("--db", default="scanner.db")
@click.option("--url", required=True, help="Target URL")
@click.option("--active/--passive", default=True)
def evasion_detect(db: str, url: str, active: bool) -> None:
    """Detect WAF on target."""
    from ..platform.evasion.engine import EvasionEngine
    database = _database(db)
    try:
        engine = EvasionEngine(database)
        result = engine.detect_waf(url, active=active)

        if result.detected:
            console.print(f"[green]WAF Detected:[/green] {result.waf_type.value}")
            console.print(f"Confidence: {result.confidence:.0%}")
        else:
            console.print("[yellow]No WAF detected[/yellow]")

        if result.evidence:
            console.print("Evidence:")
            for e in result.evidence:
                console.print(f"  - {e}")

    finally:
        _close(database)


@evasion.command("test")
@click.option("--db", default="scanner.db")
@click.option("--url", required=True, help="Target URL")
@click.option("--param", "parameter", required=True, help="Parameter to test")
@click.option("--payload", required=True, help="Base payload")
@click.option("--profile", default="generic", help="Evasion profile")
@click.option("--method", default="GET", help="HTTP method")
@click.option("--header", "headers", multiple=True, help="Custom headers (key:value)")
@click.option("--cookie", "cookies", multiple=True, help="Custom cookies (key:value)")
def evasion_test(db: str, url: str, parameter: str, payload: str,
                 profile: str, method: str, headers: tuple[str], cookies: tuple[str]) -> None:
    """Test a single payload with mutations."""
    from ..platform.evasion.engine import EvasionEngine
    database = _database(db)
    try:
        engine = EvasionEngine(database)

        h = {}
        for hv in headers:
            if ":" in hv:
                k, v = hv.split(":", 1)
                h[k.strip()] = v.strip()

        c = {}
        for cv in cookies:
            if ":" in cv:
                k, v = cv.split(":", 1)
                c[k.strip()] = v.strip()

        result = engine.run_evasion(url, parameter, payload, profile, method, h, c)

        waf = result["waf_detection"]
        if waf.detected:
            console.print(f"[green]WAF:[/green] {waf.waf_type.value} ({waf.confidence:.0%})")
        else:
            console.print("[yellow]No WAF detected[/yellow]")

        console.print(f"Tested {result['tested']} mutations, bypassed: {result['bypassed']}")

        for r in result["results"]:
            if r.get("success"):
                console.print(f"[green]SUCCESS[/green] {r['mutation'].description}: {r['mutation'].mutated[:80]}")
                console.print(f"  Status: {r['status_code']}, Length: {r['response_length']}")
                break
        else:
            console.print("[red]No successful bypass found[/red]")
            for r in result["results"][:5]:
                console.print(f"  Status: {r['status_code']}, Blocked: {r['blocked']}, WAF: {r['waf_detected']}")

    finally:
        _close(database)


@click.group()
def api_test() -> None:
    """API schema-driven testing."""


@api_test.command("load")
@click.option("--schema", required=True, help="Schema file or URL")
@click.option("--url", required=True, help="Base API URL")
@click.option("--auth", help="Auth header (Bearer token)")
@click.option("--header", "headers", multiple=True, help="Custom headers (key:value)")
@click.option("--strategies", default="valid,invalid,boundary,security", help="Test strategies")
@click.option("--delay", type=float, default=0.1, help="Delay between requests")
@click.option("--output", type=click.Path(), help="Output results file")
def api_test_load(schema: str, url: str, auth: str | None, headers: tuple[str],
                  strategies: str, delay: float, output: str | None) -> None:
    """Load schema and run API tests."""
    from ..platform.api_testing.engine import APISchemaTester

    h = {}
    for hv in headers:
        if ":" in hv:
            k, v = hv.split(":", 1)
            h[k.strip()] = v.strip()

    auth_dict = {"Authorization": f"Bearer {auth}"} if auth else None

    tester = APISchemaTester(url, schema, auth_dict, h)

    strat_list = [s.strip() for s in strategies.split(",")]
    console.print(f"Generating tests with strategies: {strat_list}")
    results = tester.run_tests(strategies=strat_list, delay=delay)

    summary = tester.get_summary(results)
    console.print("\n[bold]Test Summary:[/bold]")
    console.print(f"  Total: {summary['total']}")
    console.print(f"  Passed: {summary['passed']} ({summary['pass_rate']:.1%})")
    console.print(f"  Failed: {summary['failed']}")
    console.print(f"  Avg Response Time: {summary['avg_response_time_ms']:.0f}ms")

    for cat, stats in summary["by_category"].items():
        console.print(f"  {cat}: {stats['passed']}/{stats['total']} passed")

    if output:
        output_data = {
            "summary": summary,
            "results": [
                {
                    "test": r.test_case.name,
                    "endpoint": f"{r.test_case.endpoint.method} {r.test_case.endpoint.path}",
                    "category": r.test_case.category,
                    "passed": r.passed,
                    "status_code": r.status_code,
                    "response_time_ms": r.response_time_ms,
                    "errors": r.errors,
                    "assertions": r.assertions,
                }
                for r in results
            ],
        }
        Path(output).write_text(json.dumps(output_data, indent=2))
        console.print(f"[green]Results saved to {output}[/green]")


@api_test.command("generate")
@click.option("--schema", required=True, help="Schema file or URL")
@click.option("--strategies", default="valid,invalid,boundary,security", help="Test strategies")
@click.option("--output", type=click.Path(), help="Output test cases file")
def api_test_generate(schema: str, strategies: str, output: str | None) -> None:
    """Generate test cases from schema without executing."""
    from ..platform.api_testing.engine import PayloadGenerator, SchemaParser, TestCaseGenerator

    parser = SchemaParser().load_file(schema)
    payload_gen = PayloadGenerator()
    test_gen = TestCaseGenerator(parser, payload_gen)

    strat_list = [s.strip() for s in strategies.split(",")]
    test_cases = test_gen.generate_all(strat_list)

    console.print(f"Generated {len(test_cases)} test cases")

    for tc in test_cases[:20]:
        console.print(f"  [{tc.category}] {tc.name}")

    if len(test_cases) > 20:
        console.print(f"  ... and {len(test_cases) - 20} more")

    if output:
        output_data = [
            {
                "name": tc.name,
                "description": tc.description,
                "endpoint": f"{tc.endpoint.method} {tc.endpoint.path}",
                "category": tc.category,
                "inputs": tc.inputs,
                "expected_status": tc.expected_status,
            }
            for tc in test_cases
        ]
        Path(output).write_text(json.dumps(output_data, indent=2))
        console.print(f"[green]Test cases saved to {output}[/green]")


@api_test.command("endpoints")
@click.option("--schema", required=True, help="Schema file or URL")
def api_test_endpoints(schema: str) -> None:
    """List endpoints from schema."""
    from ..platform.api_testing.engine import SchemaParser

    parser = SchemaParser().load_file(schema)
    console.print(f"Found {len(parser.endpoints)} endpoints in {parser.schema_type.value} schema")

    for ep in parser.endpoints:
        params = ", ".join(f"{p.get('name', '')}({p.get('location', '')})" for p in ep.parameters)
        console.print(f"  {ep.method} {ep.path}")
        if ep.summary:
            console.print(f"    {ep.summary}")
        if params:
            console.print(f"    Params: {params}")
        if ep.tags:
            console.print(f"    Tags: {', '.join(ep.tags)}")


@api_test.command("mutate")
@click.option("--schema", required=True, help="Schema file")
@click.option("--endpoint", help="Specific endpoint (method path)")
@click.option("--param", help="Parameter name to mutate")
@click.option("--strategy", default="invalid", help="Mutation strategy (valid, invalid)")
def api_test_mutate(schema: str, endpoint: str | None, param: str | None, strategy: str) -> None:
    """Generate mutated payloads for endpoint parameters."""
    from ..platform.api_testing.engine import PayloadGenerator, SchemaParser

    parser = SchemaParser().load_file(schema)
    payload_gen = PayloadGenerator()

    for ep in parser.endpoints:
        if endpoint and f"{ep.method} {ep.path}" != endpoint:
            continue

        console.print(f"\n[bold]{ep.method} {ep.path}[/bold]")

        # Parameters
        for p in ep.parameters:
            if param and p.get("name", "") != param:
                continue
            value = payload_gen.generate(p.get("schema", {}), strategy)
            console.print(f"  {p.get('location', '')}:{p.get('name', '')} ({p.get('schema', {}).get('type', 'string')}) = {value}")

        # Request body
        if ep.request_body:
            body_schema = ep.request_body.get("content", {}).get("application/json", {}).get("schema", {})
            if body_schema:
                console.print(f"  body ({body_schema.get('type', 'object')}) = {payload_gen.generate(body_schema, strategy)}")


def _random_id(length: int = 12) -> str:
    import secrets
    import string
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--id", "profile_id", type=int, required=True)
@click.option("--url", required=True, help="Login URL to test")
def auth_profile_test_login(db: str, program_id: int, profile_id: int, url: str) -> None:
    """Test login with an authentication profile."""
    from ..platform.auth.session_manager import create_session_manager
    database = _database(db)
    try:
        session_mgr = create_session_manager(database, program_id)
        import asyncio
        result = asyncio.run(session_mgr.login(profile_id, url or None))
        console.print_json(json.dumps(
            {"ok": result, "profile_id": profile_id, "url": url}, default=str))
    finally:
        _close(database)


@click.group("vuln-chain")
def vuln_chain() -> None:
    """Vulnerability exploit chain management."""


@vuln_chain.command("create")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--name", required=True)
@click.option("--description", default="")
@click.option("--finding-ids", default="", help="Comma-separated finding IDs")
@click.option("--preconditions", default="", help="JSON array of preconditions")
@click.option("--postconditions", default="", help="JSON array of postconditions")
def vuln_chain_create(db: str, program_id: int, name: str, description: str,
                      finding_ids: str, preconditions: str, postconditions: str) -> None:
    """Create a vulnerability chain."""
    import json
    database = _database(db)
    try:
        fid_list = [int(x) for x in finding_ids.split(",") if x.strip()] if finding_ids else []
        pre_list = json.loads(preconditions) if preconditions else []
        post_list = json.loads(postconditions) if postconditions else []

        chain_id = database.create_vuln_chain(
            program_id=program_id,
            name=name,
            description=description,
            finding_ids=fid_list,
            preconditions=pre_list,
            postconditions=post_list,
        )
        console.print(f"Created vuln chain {chain_id}: {name}")
    except json.JSONDecodeError as e:
        console.print(f"[red]Invalid JSON: {e}[/red]")
    finally:
        _close(database)


@vuln_chain.command("add-step")
@click.option("--db", default="scanner.db")
@click.option("--chain-id", type=int, required=True)
@click.option("--finding-id", type=int, required=True)
@click.option("--name", required=True)
@click.option("--description", default="")
@click.option("--preconditions", default="", help="JSON array")
@click.option("--postconditions", default="", help="JSON array")
@click.option("--cvss-vector", default="")
@click.option("--cvss-score", type=float, default=0.0)
@click.option("--evidence-ids", default="", help="JSON array")
@click.option("--order", type=int, default=None)
def vuln_chain_add_step(db: str, chain_id: int, finding_id: int, name: str,
                        description: str, preconditions: str, postconditions: str,
                        cvss_vector: str, cvss_score: float, evidence_ids: str,
                        order: int | None) -> None:
    """Add a step to a vulnerability chain."""
    import json
    database = _database(db)
    try:
        pre_list = json.loads(preconditions) if preconditions else []
        post_list = json.loads(postconditions) if postconditions else []
        evidence_list = json.loads(evidence_ids) if evidence_ids else []

        step_id = database.add_vuln_chain_step(
            chain_id=chain_id,
            finding_id=finding_id,
            name=name,
            description=description,
            preconditions=pre_list,
            postconditions=post_list,
            cvss_vector=cvss_vector,
            cvss_score=cvss_score,
            evidence_ids=evidence_list,
            order=order,
        )
        console.print(f"Added step {step_id} to chain {chain_id}")
    except json.JSONDecodeError as e:
        console.print(f"[red]Invalid JSON: {e}[/red]")
    finally:
        _close(database)


@vuln_chain.command("get")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--id", "chain_id", type=int, required=True)
def vuln_chain_get(db: str, program_id: int, chain_id: int) -> None:
    """Get vulnerability chain details."""
    database = _database(db)
    try:
        chain = database.get_vuln_chain(program_id, chain_id)
        if chain:
            console.print_json(json.dumps(chain, default=str))
        else:
            console.print("[red]Chain not found[/red]")
    finally:
        _close(database)


@vuln_chain.command("list")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--status", default=None)
def vuln_chain_list(db: str, program_id: int, status: str | None) -> None:
    """List vulnerability chains."""
    database = _database(db)
    try:
        chains = database.list_vuln_chains(program_id, status=status)
        for c in chains:
            console.print(f"{c['id']:<5} {c['name']:<30} {c['status']:<15} findings={len(c['finding_ids'])}")
    finally:
        _close(database)


@vuln_chain.command("update")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--id", "chain_id", type=int, required=True)
@click.option("--status", type=click.Choice(["discovered", "validated", "exploited", "false_positive"]), default=None)
@click.option("--cvss-aggregate", default=None, help="JSON object")
@click.option("--blast-radius", default=None, help="JSON object")
def vuln_chain_update(db: str, program_id: int, chain_id: int, status: str | None,
                      cvss_aggregate: str | None, blast_radius: str | None) -> None:
    """Update vulnerability chain status/metrics."""
    import json
    database = _database(db)
    try:
        cvss = json.loads(cvss_aggregate) if cvss_aggregate else None
        blast = json.loads(blast_radius) if blast_radius else None

        ok = database.update_vuln_chain(program_id, chain_id,
                                        status=status, cvss_aggregate=cvss,
                                        blast_radius=blast)
        console.print("Updated" if ok else "Not found")
    except json.JSONDecodeError as e:
        console.print(f"[red]Invalid JSON: {e}[/red]")
    finally:
        _close(database)


# =============================================================================
# Client-side vulnerability detection CLI
# =============================================================================

@click.group()
def clientside() -> None:
    """Client-side vulnerability detection."""


@clientside.command("scan")
@click.argument("url")
@click.option("--headless/--headed", default=True)
@click.option("--output", type=click.Path(), help="Output results file")
@click.option("--scan-types", default="dom_xss,prototype_pollution,post_message,taint,spa", help="Comma-separated scan types")
def clientside_scan(url: str, headless: bool, output: str | None, scan_types: str) -> None:
    """Scan a URL for client-side vulnerabilities."""
    import asyncio

    from scanner.platform.clientside import ClientSideEngine

    scan_types_list = [s.strip() for s in scan_types.split(",")]

    async def run():
        engine = ClientSideEngine(headless=headless)
        await engine.start()
        try:
            result = await engine.scan_url(url, scan_types_list)
            if output:
                import json
                with open(output, 'w') as f:
                    json.dump(result.__dict__, f, indent=2, default=str)
            else:
                console.print(f"[bold]Scan ID:[/bold] {result.scan_id}")
                console.print(f"[bold]URL:[/bold] {result.url}")
                console.print(f"[bold]DOM XSS:[/bold] {len(result.dom_xss_findings)}")
                console.print(f"[bold]Prototype Pollution:[/bold] {len(result.prototype_pollution_findings)}")
                console.print(f"[bold]PostMessage:[/bold] {len(result.post_message_findings)}")
                console.print(f"[bold]Taint Flows:[/bold] {len(result.taint_flows)}")
                console.print(f"[bold]Routes:[/bold] {len(result.routes_discovered)}")
        finally:
            await engine.stop()

    asyncio.run(run())


@clientside.command("spa-crawl")
@click.argument("url")
@click.option("--headless/--headed", default=True)
@click.option("--output", type=click.Path(), help="Output routes file")
def clientside_spa_crawl(url: str, headless: bool, output: str | None) -> None:
    """Discover routes in a Single Page Application."""
    import asyncio
    import json

    from scanner.platform.clientside import ClientSideEngine

    async def run():
        engine = ClientSideEngine(headless=headless)
        await engine.start()
        try:
            routes = await engine.spa_crawler.discover_routes(url)
            if output:
                with open(output, 'w') as f:
                    json.dump(routes, f, indent=2)
            else:
                for route in routes:
                    console.print(route)
        finally:
            await engine.stop()

    asyncio.run(run())


# =============================================================================
# Supply chain analysis CLI
# =============================================================================

@click.group()
def supplychain() -> None:
    """Supply chain / dependency analysis."""


@supplychain.command("sbom")
@click.argument("path", type=click.Path(exists=True))
@click.option("--name", help="Project name")
@click.option("--version", default="1.0.0", help="Project version")
@click.option("--format", "fmt", type=click.Choice(["spdx", "cyclonedx", "json"]), default="spdx")
@click.option("--output", type=click.Path(), help="Output file")
def supplychain_sbom(path: str, name: str | None, version: str, fmt: str, output: str | None) -> None:
    """Generate SBOM from project directory."""
    import asyncio
    import json

    from scanner.platform.supplychain import SBOMGenerator

    async def run():
        generator = SBOMGenerator()
        sbom = await generator.generate(Path(path), name, version)

        if fmt == "spdx":
            data = sbom.to_spdx_json()
        elif fmt == "cyclonedx":
            data = sbom.to_cyclonedx_json()
        else:
            data = sbom.__dict__

        if output:
            with open(output, 'w') as f:
                json.dump(data, f, indent=2, default=str)
        else:
            console.print(json.dumps(data, indent=2, default=str))

    asyncio.run(run())


@supplychain.command("scan")
@click.argument("path", type=click.Path(exists=True))
@click.option("--name", help="Project name")
@click.option("--version", default="1.0.0", help="Project version")
@click.option("--github-token", envvar="GITHUB_TOKEN", help="GitHub API token")
@click.option("--nvd-api-key", envvar="NVD_API_KEY", help="NVD API key")
@click.option("--output", type=click.Path(), help="Output results file")
def supplychain_scan(path: str, name: str | None, version: str, github_token: str | None, nvd_api_key: str | None, output: str | None) -> None:
    """Scan project for supply chain vulnerabilities."""
    import asyncio

    from scanner.platform.supplychain import SupplyChainEngine

    api_keys = {}
    if github_token:
        api_keys["github"] = github_token
    if nvd_api_key:
        api_keys["nvd"] = nvd_api_key

    async def run():
        engine = SupplyChainEngine(api_keys=api_keys)
        try:
            result = await engine.scan_project(Path(path), name, version)
            if output:
                with open(output, 'w') as f:
                    json.dump(result.__dict__, f, indent=2, default=str)
            else:
                console.print(f"[bold]Scan ID:[/bold] {result.scan_id}")
                console.print(f"[bold]Project:[/bold] {result.project_path}")
                console.print(f"[bold]Dependencies:[/bold] {result.summary.get('total_dependencies', 0)}")
                console.print(f"[bold]CVEs:[/bold] {result.summary.get('cve_count', 0)} (Critical: {result.summary.get('critical_cves', 0)}, High: {result.summary.get('high_cves', 0)})")
                console.print(f"[bold]License Violations:[/bold] {result.summary.get('license_violations', 0)}")
                console.print(f"[bold]Malicious Packages:[/bold] {result.summary.get('malicious_packages', 0)}")
        finally:
            await engine.close()

    asyncio.run(run())


@supplychain.command("cve-check")
@click.argument("lock_file", type=click.Path(exists=True))
@click.option("--ecosystem", type=click.Choice(["npm", "pypi", "cargo", "go", "maven", "composer", "nuget"]), required=True)
@click.option("--github-token", envvar="GITHUB_TOKEN", help="GitHub API token")
@click.option("--nvd-api-key", envvar="NVD_API_KEY", help="NVD API key")
@click.option("--output", type=click.Path(), help="Output results file")
def supplychain_cve_check(lock_file: str, ecosystem: str, github_token: str | None, nvd_api_key: str | None, output: str | None) -> None:
    """Check a lock file for CVEs."""
    import asyncio

    from scanner.platform.supplychain import SupplyChainEngine

    api_keys = {}
    if github_token:
        api_keys["github"] = github_token
    if nvd_api_key:
        api_keys["nvd"] = nvd_api_key

    async def run():
        engine = SupplyChainEngine(api_keys=api_keys)
        try:
            result = await engine.scan_lock_file(Path(lock_file), ecosystem)
            if output:
                with open(output, 'w') as f:
                    json.dump(result.__dict__, f, indent=2, default=str)
            else:
                console.print(f"[bold]Scan ID:[/bold] {result.scan_id}")
                console.print(f"[bold]Lock File:[/bold] {result.project_path}")
                console.print(f"[bold]Ecosystem:[/bold] {result.summary.get('ecosystem', ecosystem)}")
                console.print(f"[bold]Dependencies:[/bold] {result.summary.get('total_dependencies', 0)}")
                console.print(f"[bold]CVEs:[/bold] {result.summary.get('cve_count', 0)} (Critical: {result.summary.get('critical_cves', 0)}, High: {result.summary.get('high_cves', 0)})")
        finally:
            await engine.close()

    asyncio.run(run())


@supplychain.command("license-check")
@click.argument("lock_file", type=click.Path(exists=True))
@click.option("--ecosystem", type=click.Choice(["npm", "pypi", "cargo", "go", "maven", "composer", "nuget"]), required=True)
@click.option("--policy", type=click.Path(exists=True), help="License policy JSON file")
@click.option("--output", type=click.Path(), help="Output results file")
def supplychain_license_check(lock_file: str, ecosystem: str, policy: str | None, output: str | None) -> None:
    """Check a lock file for license compliance."""
    import asyncio
    import json

    from scanner.platform.supplychain import LicenseScanner, SBOMGenerator

    policy_dict = None
    if policy:
        with open(policy) as f:
            policy_dict = json.load(f)

    async def run():
        generator = SBOMGenerator()
        deps = await generator.parsers[ecosystem](Path(lock_file))

        scanner = LicenseScanner(policy_dict)
        findings = scanner.scan(deps)

        if output:
            with open(output, 'w') as f:
                json.dump([f.__dict__ for f in findings], f, indent=2, default=str)
        else:
            for f in findings:
                console.print(f"{f.dependency.name}@{f.dependency.version}: {f.license} - {f.category} ({f.severity})")

    asyncio.run(run())


# =============================================================================
# Business Logic Testing CLI
# =============================================================================

@click.group()
def business_logic() -> None:
    """Business logic vulnerability testing."""


@business_logic.command("scan")
@click.argument("url")
@click.option("--spec", type=click.Path(exists=True), help="OpenAPI/GraphQL spec file")
@click.option("--auth-header", "auth_headers", multiple=True, help="Auth header (key:value)")
@click.option("--base-param", "base_params", multiple=True, help="Base parameter (key=value)")
@click.option("--max-concurrent", default=10, help="Max concurrent requests")
@click.option("--timeout", default=30.0, help="Request timeout")
@click.option("--output", type=click.Path(), help="Output results file")
def business_logic_scan(url: str, spec: str | None, auth_headers: tuple, base_params: tuple,
                        max_concurrent: int, timeout: float, output: str | None) -> None:
    """Scan endpoints for business logic vulnerabilities."""
    import asyncio

    from scanner.platform.business_logic import BusinessLogicEngine, Endpoint, Parameter, ParamType  # type: ignore[attr-defined]

    auth_dict = {}
    for h in auth_headers:
        if ":" in h:
            k, v = h.split(":", 1)
            auth_dict[k.strip()] = v.strip()

    params_dict = {}
    for p in base_params:
        if "=" in p:
            k, v = p.split("=", 1)
            params_dict[k.strip()] = v.strip()

    endpoints = []
    if spec:
        import json
        with open(spec) as f:
            spec_data = json.load(f)
        endpoints = _parse_spec_to_endpoints(spec_data)
    else:
        endpoints = [
            Endpoint(path="/api/test", method="POST", parameters=[
                Parameter(name="id", param_type=ParamType.INTEGER, required=True),
                Parameter(name="quantity", param_type=ParamType.INTEGER),
                Parameter(name="price", param_type=ParamType.FLOAT),
                Parameter(name="coupon", param_type=ParamType.STRING),
                Parameter(name="user_id", param_type=ParamType.INTEGER),
            ]),
        ]

    async def run():
        engine = BusinessLogicEngine(url, auth_dict, max_concurrent, timeout)
        await engine.start()
        try:
            result = await engine.scan_endpoints(endpoints, params_dict)
            if output:
                with open(output, 'w') as f:
                    json.dump(result.__dict__, f, indent=2, default=str)
            else:
                console.print(f"[bold]Scan ID:[/bold] {result.scan_id}")
                console.print(f"[bold]Target:[/bold] {result.target_url}")
                console.print(f"[bold]Endpoints:[/bold] {result.endpoints_tested}")
                console.print(f"[bold]Mutations:[/bold] {result.summary.get('total_mutations', 0)}")
                console.print(f"[bold]Successful:[/bold] {result.summary.get('successful_mutations', 0)}")
                console.print(f"[bold]Patterns:[/bold] {result.summary.get('pattern_matches', 0)}")
                console.print(f"[bold]  Critical:[/bold] {result.summary.get('critical_patterns', 0)}")
                console.print(f"[bold]  High:[/bold] {result.summary.get('high_patterns', 0)}")
                console.print(f"[bold]Race Conditions:[/bold] {result.summary.get('race_conditions_tested', 0)}")
                console.print(f"[bold]  Vulnerable:[/bold] {result.summary.get('race_vulnerabilities', 0)}")
        finally:
            await engine.stop()

    asyncio.run(run())


@business_logic.command("idor")
@click.argument("url")
@click.argument("endpoint")
@click.argument("param")
@click.argument("original_value")
@click.option("--test-values", help="Comma-separated test values")
@click.option("--auth-header", "auth_headers", multiple=True, help="Auth header (key:value)")
@click.option("--method", default="GET", help="HTTP method")
@click.option("--output", type=click.Path(), help="Output results file")
def business_logic_idor(url: str, endpoint: str, param: str, original_value: str,
                       test_values: str | None, auth_headers: tuple, method: str, output: str | None) -> None:
    """Test for IDOR on a specific parameter."""
    import asyncio

    import httpx

    from scanner.platform.business_logic import Endpoint, IDORFinder, Parameter, ParamType  # type: ignore[attr-defined]

    auth_dict = {}
    for h in auth_headers:
        if ":" in h:
            k, v = h.split(":", 1)
            auth_dict[k.strip()] = v.strip()

    test_vals = [v.strip() for v in test_values.split(",")] if test_values else [
        str(int(original_value) + i) for i in range(-5, 6) if i != 0
    ]

    ep = Endpoint(path=endpoint, method=method, parameters=[
        Parameter(name=param, param_type=ParamType.INTEGER)
    ])

    async def run():
        async with httpx.AsyncClient(base_url=url, headers=auth_dict) as client:
            finder = IDORFinder(client)
            results = await finder.test_idor(ep, param, original_value, test_vals)

            if output:
                with open(output, 'w') as f:
                    json.dump([r.__dict__ for r in results], f, indent=2, default=str)
            else:
                for r in results:
                    status = "[green]ACCESSIBLE[/green]" if r.accessible else "[red]DENIED[/red]"
                    console.print(f"{r.tested_value}: {status} (HTTP {r.response_status})")

    asyncio.run(run())


@business_logic.command("race")
@click.argument("url")
@click.argument("endpoint")
@click.option("--method", default="POST", help="HTTP method")
@click.option("--param", "params", multiple=True, help="Parameter (key=value)")
@click.option("--requests", default=10, help="Number of concurrent requests")
@click.option("--auth-header", "auth_headers", multiple=True, help="Auth header (key:value)")
@click.option("--output", type=click.Path(), help="Output results file")
def business_logic_race(url: str, endpoint: str, method: str, params: tuple,
                       requests: int, auth_headers: tuple, output: str | None) -> None:
    """Test for race conditions on an endpoint."""
    import asyncio

    import httpx

    from scanner.platform.business_logic import Endpoint, Parameter, ParamType, RaceConditionTester  # type: ignore[attr-defined]

    auth_dict = {}
    for h in auth_headers:
        if ":" in h:
            k, v = h.split(":", 1)
            auth_dict[k.strip()] = v.strip()

    params_dict = {}
    for p in params:
        if "=" in p:
            k, v = p.split("=", 1)
            params_dict[k.strip()] = v.strip()

    ep = Endpoint(path=endpoint, method=method, parameters=[
        Parameter(name=k, param_type=ParamType.STRING) for k in params_dict
    ])

    async def run():
        async with httpx.AsyncClient(base_url=url, headers=auth_dict) as client:
            tester = RaceConditionTester()
            result = await tester.test_endpoint(client, ep, params_dict, requests)

            if output:
                with open(output, 'w') as f:
                    json.dump(result.__dict__, f, indent=2, default=str)
            else:
                console.print(f"[bold]Endpoint:[/bold] {result.endpoint}")
                console.print(f"[bold]Requests:[/bold] {result.concurrent_requests}")
                console.print(f"[bold]Successful:[/bold] {len([r for r in result.responses if 'status' in r])}")
                console.print(f"[bold]Vulnerable:[/bold] {'YES' if result.vulnerability_found else 'NO'}")
                for change in result.state_changes:
                    console.print(f"  [yellow]{change['type']}[/yellow]: {change}")

    asyncio.run(run())


def _parse_spec_to_endpoints(spec_data: dict) -> list:
    from scanner.platform.business_logic import Endpoint, Parameter  # type: ignore[attr-defined]
    endpoints = []

    if "paths" in spec_data:
        for path, methods in spec_data["paths"].items():
            for method, details in methods.items():
                if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    continue
                params = []
                for p in details.get("parameters", []):
                    param_type = _map_openapi_type(p.get("schema", {}).get("type", "string"))
                    params.append(Parameter(
                        name=p["name"],
                        param_type=param_type,
                        required=p.get("required", False),
                        location=p.get("in", "query"),
                    ))
                endpoints.append(Endpoint(
                    path=path,
                    method=method.upper(),
                    parameters=params,
                ))
    return endpoints


def _map_openapi_type(t: str) -> ParamType:
    from scanner.platform.business_logic import ParamType  # type: ignore[attr-defined]
    mapping = {
        "integer": ParamType.INTEGER,
        "number": ParamType.FLOAT,
        "string": ParamType.STRING,
        "boolean": ParamType.BOOLEAN,
        "array": ParamType.ARRAY,
        "object": ParamType.OBJECT,
    }
    return mapping.get(t, ParamType.STRING)


# =============================================================================
# Continuous Monitoring CLI
# =============================================================================

@click.group()
def monitor() -> None:
    """Continuous monitoring and regression tracking."""


@monitor.command("schedule")
@click.option("--name", required=True, help="Schedule name")
@click.option("--url", required=True, help="Target URL")
@click.option("--cron", help="Cron expression (e.g., '0 2 * * *')")
@click.option("--interval", type=int, help="Interval in seconds")
@click.option("--scan-config", type=click.Path(exists=True), help="Scan config JSON file")
@click.option("--enabled/--disabled", default=True)
@click.option("--db", default="scanner.db")
def monitor_schedule(name: str, url: str, cron: str | None, interval: int | None,
                    scan_config: str | None, enabled: bool, db: str) -> None:
    """Create a scheduled scan."""
    import hashlib
    import json
    import time

    from scanner.platform.monitoring import ScanSchedule, ScheduleType  # type: ignore[attr-defined]

    config = {}
    if scan_config:
        with open(scan_config) as f:
            config = json.load(f)

    schedule_id = hashlib.md5(f"{name}{url}{time.time()}".encode()).hexdigest()[:12]

    if cron:
        sched_type = ScheduleType.CRON
    elif interval:
        sched_type = ScheduleType.INTERVAL
    else:
        console.print("[red]Either --cron or --interval required[/red]")
        return

    schedule = ScanSchedule(
        schedule_id=schedule_id,
        name=name,
        schedule_type=sched_type,
        cron_expression=cron,
        interval_seconds=interval,
        target_url=url,
        scan_config=config,
        enabled=enabled,
    )

    database = _database(db)
    try:
        database.save_scan_schedule(schedule)
        console.print(f"[green]Schedule created:[/green] {schedule_id}")
    finally:
        _close(database)


@monitor.command("list-schedules")
@click.option("--db", default="scanner.db")
def monitor_list_schedules(db: str) -> None:
    """List all scheduled scans."""
    database = _database(db)
    try:
        schedules = database.get_scan_schedules()
        for s in schedules:
            status = "[green]enabled[/green]" if s.enabled else "[red]disabled[/red]"
            next_run = f"next: {time.ctime(s.next_run)}" if s.next_run else "never"
            console.print(f"{s.schedule_id} | {s.name} | {status} | {s.schedule_type.value} | {next_run}")
    finally:
        _close(database)


@monitor.command("run-schedule")
@click.option("--db", default="scanner.db")
@click.argument("schedule_id")
def monitor_run_schedule(db: str, schedule_id: str) -> None:
    """Manually trigger a scheduled scan."""
    import asyncio

    from scanner.platform.monitoring import MonitoringEngine

    database = _database(db)
    try:
        schedule = database.get_scan_schedule(schedule_id)
        if not schedule:
            console.print("[red]Schedule not found[/red]")
            return

        async def run():
            engine = MonitoringEngine(db)
            result = await engine.run_scheduled_scan(schedule)
            console.print(f"[green]Scan completed:[/green] {result['scan_id']}")
            console.print(f"Findings: {result['summary'].get('total', 0)}")

        asyncio.run(run())
    finally:
        _close(database)


# =====================================================================
# HUNT ORCHESTRATION SYSTEM
# =====================================================================

HUNT_PHASES = [
    ("recon", "Collect DNS, certificates, assets, infrastructure and technology.",
     "enumerator hunt recon --session <id>"),
    ("map", "Build an application map from recon assets (crawl, API, access).",
     "enumerator hunt map --session <id>"),
    ("intel", "Correlate assets and rank risk with intelligence engine.",
     "enumerator hunt intel --session <id>"),
    ("test", "Run security checks and vulnerability detection.",
     "enumerator hunt test --session <id>"),
    ("validate", "Aggregate validation state for stored candidates.",
     "enumerator hunt validate --session <id>"),
    ("report", "Render reports from the database.",
     "enumerator hunt report --session <id>"),
]

PHASE_COMMANDS = {
    "recon": ["recon"],
    "map": ["crawl", "api", "access"],
    "intel": ["intelligence"],
    "test": ["security", "parameters", "auth", "active_confirm"],
    "validate": ["validate"],
    "report": ["report"],
}


@click.group()
def hunt() -> None:
    """Guided hunt orchestration: session management, phase execution, and command assistance."""


@hunt.command("init")
@click.option("--program", "program_id", type=int, required=True, help="Program ID")
@click.option("--target", required=True, help="Root domain to hunt")
@click.option("--name", default="", help="Session name")
@click.option("--webhook", help="Webhook URL for notifications")
@click.option("--db", default="scanner.db")
def hunt_init(program_id: int, target: str, name: str, webhook: str | None, db: str) -> None:
    """Create a new guided hunt session."""
    database = _database(db)
    try:
        database.ensure_program_active(program_id)
        config = {"target": target}
        if webhook:
            config["webhook_url"] = webhook
        session_id = database.create_hunt_session(
            program_id=program_id,
            root_domain=target,
            name=name or f"hunt-{target}",
            config=config
        )
        console.print(f"[green]Hunt session {session_id} created for {target}[/green]")
        if webhook:
            console.print(f"[dim]Webhook notifications enabled: {webhook}[/dim]")
        console.print("[dim]Phases:[/dim]")
        for phase_name, desc, _hint in HUNT_PHASES:
            console.print(f"  {phase_name}: {desc}")
        console.print(f"\n[bold]Start with:[/bold] enumerator hunt recon --session {session_id}")
    finally:
        _close(database)


@hunt.command("list")
@click.option("--program", "program_id", type=int, default=None)
@click.option("--status", default=None)
@click.option("--db", default="scanner.db")
def hunt_list(program_id: int | None, status: str | None, db: str) -> None:
    """List hunt sessions."""
    database = _database(db)
    try:
        sessions = database.list_hunt_sessions(program_id, status)
        if not sessions:
            console.print("[dim]No hunt sessions found[/dim]")
            return
        for s in sessions:
            completed = len(s["completed_phases"])
            total = len(HUNT_PHASES)
            console.print(
                f"{s['id']:<4} {s['status']:<10} {s['current_phase']:<8} "
                f"{completed}/{total}  {s['root_domain']}  {s['name']}"
            )
    finally:
        _close(database)


@hunt.command("show")
@click.argument("session_id", type=int)
@click.option("--db", default="scanner.db")
def hunt_show(session_id: int, db: str) -> None:
    """Show hunt session details with phase status."""
    database = _database(db)
    try:
        session = database.get_hunt_session(session_id)
        if not session:
            raise click.ClickException(f"hunt session {session_id} not found")
        
        console.print(f"[bold]Hunt Session {session['id']}[/bold]")
        console.print(f"  Name: {session['name']}")
        console.print(f"  Program: {session['program_id']}")
        console.print(f"  Target: {session['root_domain']}")
        console.print(f"  Status: {session['status']}")
        console.print(f"  Current Phase: {session['current_phase']}")
        console.print(f"  Created: {session['created_at']}")
        console.print(f"  Updated: {session['updated_at']}")
        if session['finished_at']:
            console.print(f"  Finished: {session['finished_at']}")
        
        phases = database.get_hunt_phases(session_id)
        console.print("\n[bold]Phases:[/bold]")
        for p in phases:
            status_color = {
                "pending": "dim", "running": "yellow", "completed": "green",
                "failed": "red", "skipped": "blue"
            }.get(p["status"], "white")
            console.print(
                f"  [{status_color}]{p['name']:<10}[/{status_color}] "
                f"[{status_color}]{p['status']:<10}[/{status_color}] "
                f"({p['description']})"
            )
            if p["command_hint"]:
                console.print(f"    Command: {p['command_hint']}")
            if p["error"]:
                console.print(f"    [red]Error: {p['error']}[/red]")
    finally:
        _close(database)


@hunt.command("next")
@click.argument("session_id", type=int)
@click.option("--db", default="scanner.db")
def hunt_next(session_id: int, db: str) -> None:
    """Show the next recommended command for the hunt session."""
    database = _database(db)
    try:
        session = database.get_hunt_session(session_id)
        if not session:
            raise click.ClickException(f"hunt session {session_id} not found")
        
        phases = database.get_hunt_phases(session_id)
        
        # Find first non-completed phase
        for p in phases:
            if p["status"] in ("pending", "running"):
                console.print("[bold]Next step:[/bold]")
                console.print(f"  Phase: {p['name']}")
                console.print(f"  Description: {p['description']}")
                console.print(f"  Command: {p['command_hint'].replace('<id>', str(session_id))}")
                return
        
        console.print("[green]All phases completed![/green]")
    finally:
        _close(database)


@hunt.command("explain")
@click.argument("session_id", type=int)
@click.option("--phase", default=None, help="Explain a specific phase")
@click.option("--db", default="scanner.db")
def hunt_explain(session_id: int, phase: str | None, db: str) -> None:
    """Explain what a phase does and what commands it runs."""
    database = _database(db)
    try:
        session = database.get_hunt_session(session_id)
        if not session:
            raise click.ClickException(f"hunt session {session_id} not found")
        
        phases = database.get_hunt_phases(session_id)
        
        if phase:
            target_phases = [p for p in phases if p["name"] == phase]
        else:
            # Explain current phase
            target_phases = [p for p in phases if p["name"] == session["current_phase"]]
        
        for p in target_phases:
            console.print(f"[bold]{p['name'].upper()} Phase[/bold]")
            console.print(f"  {p['description']}")
            console.print(f"  Command: {p['command_hint'].replace('<id>', str(session_id))}")
            
            if p["name"] in PHASE_COMMANDS:
                console.print("  Workflow modules:")
                for mod in PHASE_COMMANDS[p["name"]]:
                    console.print(f"    - {mod}")
    finally:
        _close(database)


def _send_hunt_notification(session: dict, phase_name: str, status: str, 
                            webhook_url: str | None = None) -> None:
    """Send notification on hunt phase completion/failure."""
    if not webhook_url:
        # Check for webhook in session config
        config = session.get("config", {})
        webhook_url = config.get("webhook_url")
    
    if webhook_url:
        try:

            import httpx
            payload = {
                "event": "hunt_phase_" + status,
                "session_id": session["id"],
                "session_name": session["name"],
                "target": session["root_domain"],
                "phase": phase_name,
                "status": status,
                "program_id": session["program_id"],
                "timestamp": _now(),
            }
            httpx.post(webhook_url, json=payload, timeout=10)
        except Exception:
            pass  # Silently fail notifications


def _create_findings_from_test(database, session: dict, results: list) -> int:
    """Create findings from test phase security results."""
    count = 0
    program_id = session["program_id"]
    
    # Get security findings created by the security module
    security_findings = database.list_security_findings()
    for f in security_findings:
        try:
            # Check if this is a new finding related to this hunt
            # Create a finding in the main findings table if confirmed
            if f.get("status") in ("confirmed", "vulnerable"):
                finding_id = database.create_finding(
                    program_id=program_id,
                    subdomain=f.get("asset", ""),
                    service=f.get("check_name", ""),
                    target=f.get("url", ""),
                    status="open",
                    severity=f.get("severity", "medium"),
                    confidence=f.get("confidence", 50),
                    notes=f"Hunt session {session['id']}: {f.get('description', '')}",
                )
                if finding_id:
                    count += 1
        except Exception:
            continue
    
    return count


def _run_hunt_phase(session_id: int, phase_name: str, db: str, force: bool = False,
                    checks: list[str] | None = None, mode: str | None = None) -> None:
    """Run a hunt phase by executing its workflow modules."""
    database = _database(db)
    try:
        session = database.get_hunt_session(session_id)
        if not session:
            raise click.ClickException(f"hunt session {session_id} not found")
        
        if phase_name not in PHASE_COMMANDS:
            raise click.ClickException(f"unknown phase: {phase_name}")
        
        # Check if phase already completed and not forced
        phases = database.get_hunt_phases(session_id)
        phase = next((p for p in phases if p["name"] == phase_name), None)
        if phase and phase["status"] == "completed" and not force:
            console.print(f"[yellow]Phase {phase_name} already completed. Use --force to re-run.[/yellow]")
            return
        
        database.start_hunt_phase(session_id, phase_name)
        console.print(f"[bold]Running {phase_name} phase...[/bold]")
        
        modules = PHASE_COMMANDS[phase_name]
        from scanner.core.audit import AuditLog
        from scanner.core.config import load_config
        from scanner.core.metrics import Metrics
        from scanner.core.scope import ProgramScope
        from scanner.verify.fingerprints import FingerprintDB
        from scanner.workflow.engine import run_modules
        
        # Get config
        cfg = load_config("scanner/config.yaml")
        cfg_dict = cfg.model_dump()
        
        # Apply mode config if provided
        if mode:
            cfg_dict["recon_mode"] = mode
        
        scope = ProgramScope.from_rules(database.list_scope_rules(session["program_id"]))
        fpdb = FingerprintDB.from_config(cfg_dict)
        audit = AuditLog(cfg.settings.audit_log)
        metrics = Metrics()
        
        # Run workflow modules
        results = run_modules(
            db=database,
            program_id=session["program_id"],
            root=session["root_domain"],
            modules=modules,
            cfg_dict=cfg_dict,
            scope=scope,
            audit=audit,
            metrics=metrics,
            fpdb=fpdb,
            force=force,
            checks=checks
        )
        
        # Check results
        failed = [r for r in results if r["status"] == "failed"]
        if failed:
            error = "; ".join(f"{r['module']}: {r.get('error', 'unknown')}" for r in failed)
            database.fail_hunt_phase(session_id, phase_name, error)
            console.print(f"[red]Phase {phase_name} failed:[/red] {error}")
            _send_hunt_notification(session, phase_name, "failed")
        else:
            # Integration: create findings from test phase
            findings_created = 0
            if phase_name == "test":
                findings_created = _create_findings_from_test(database, session, results)
                if findings_created:
                    console.print(f"[green]Created {findings_created} finding(s) from test results[/green]")
            
            database.complete_hunt_phase(session_id, phase_name, {"modules": results, "findings_created": findings_created})
            console.print(f"[green]Phase {phase_name} completed successfully[/green]")
            _send_hunt_notification(session, phase_name, "completed")
            
            # Show next step
            session = database.get_hunt_session(session_id)
            if session and session["current_phase"] != phase_name:
                console.print(f"\n[bold]Next phase:[/bold] {session['current_phase']}")
                console.print(f"  Command: enumerator hunt {session['current_phase']} --session {session_id}")
    except Exception as e:
        database.fail_hunt_phase(session_id, phase_name, str(e))
        if session is not None:
            _send_hunt_notification(session, phase_name, "failed")
        raise
    finally:
        _close(database)


@hunt.command("recon")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--force", is_flag=True, help="Re-run even if completed")
@click.option("--mode", type=click.Choice(["passive", "active", "aggressive"]), help="Recon mode")
@click.option("--db", default="scanner.db")
def hunt_recon(session_id: int, force: bool, mode: str | None, db: str) -> None:
    """Run reconnaissance phase."""
    _run_hunt_phase(session_id, "recon", db, force, mode=mode)


@hunt.command("map")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--force", is_flag=True, help="Re-run even if completed")
@click.option("--db", default="scanner.db")
def hunt_map(session_id: int, force: bool, db: str) -> None:
    """Run application mapping phase."""
    _run_hunt_phase(session_id, "map", db, force)


@hunt.command("intel")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--force", is_flag=True, help="Re-run even if completed")
@click.option("--db", default="scanner.db")
def hunt_intel(session_id: int, force: bool, db: str) -> None:
    """Run intelligence correlation phase."""
    _run_hunt_phase(session_id, "intel", db, force)


@hunt.command("test")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--force", is_flag=True, help="Re-run even if completed")
@click.option("--checks", help="Comma-separated list of checks (e.g., sqli,xss,ssrf)")
@click.option("--db", default="scanner.db")
def hunt_test(session_id: int, force: bool, checks: str | None, db: str) -> None:
    """Run security testing phase."""
    check_list = [c.strip() for c in checks.split(",")] if checks else None
    _run_hunt_phase(session_id, "test", db, force, checks=check_list)


@hunt.command("validate")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--force", is_flag=True, help="Re-run even if completed")
@click.option("--db", default="scanner.db")
def hunt_validate(session_id: int, force: bool, db: str) -> None:
    """Run validation phase."""
    _run_hunt_phase(session_id, "validate", db, force)


@hunt.command("report")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--force", is_flag=True, help="Re-run even if completed")
@click.option("--db", default="scanner.db")
def hunt_report(session_id: int, force: bool, db: str) -> None:
    """Run reporting phase."""
    _run_hunt_phase(session_id, "report", db, force)


@hunt.command("resume")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def hunt_resume(session_id: int, db: str) -> None:
    """Resume hunt from the current phase."""
    database = _database(db)
    try:
        session = database.get_hunt_session(session_id)
        if not session:
            raise click.ClickException(f"hunt session {session_id} not found")
        
        current = session["current_phase"]
        console.print(f"[bold]Resuming from {current} phase...[/bold]")
        _run_hunt_phase(session_id, current, db)
    finally:
        _close(database)


@hunt.command("pause")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def hunt_pause(session_id: int, db: str) -> None:
    """Pause a hunt session."""
    database = _database(db)
    try:
        ok = database.update_hunt_session(session_id, status="paused")
        console.print(f"[yellow]Session {session_id} paused[/yellow]" if ok
                      else f"[red]Session {session_id} not found[/red]")
    finally:
        _close(database)


@hunt.command("complete")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def hunt_complete(session_id: int, db: str) -> None:
    """Mark a hunt session as completed."""
    database = _database(db)
    try:
        ok = database.update_hunt_session(session_id, status="completed", finished_at=_now())
        console.print(f"[green]Session {session_id} completed[/green]" if ok
                      else f"[red]Session {session_id} not found[/red]")
    finally:
        _close(database)


@hunt.command("notes")
@click.option("--session", "session_id", type=int, required=True)
@click.argument("note_text")
@click.option("--phase", help="Associate note with a specific phase")
@click.option("--db", default="scanner.db")
def hunt_notes(session_id: int, note_text: str, phase: str | None, db: str) -> None:
    """Add a note to the hunt session."""
    database = _database(db)
    try:
        session = database.get_hunt_session(session_id)
        if not session:
            raise click.ClickException(f"hunt session {session_id} not found")
        
        # Get existing notes
        notes = session.get("notes") or ""
        timestamp = _now()
        new_note = f"[{timestamp}] {note_text}\n"
        if phase:
            new_note = f"[{timestamp}] [{phase}] {note_text}\n"
        
        updated_notes = notes + new_note
        ok = database.update_hunt_session(session_id, notes=updated_notes)
        console.print(f"[green]Note added to session {session_id}[/green]" if ok
                      else "[red]Failed to add note[/red]")
    finally:
        _close(database)


@hunt.command("export")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--format", "output_format", type=click.Choice(["json", "markdown"]), default="json")
@click.option("--output", help="Output file path (default: stdout)")
@click.option("--db", default="scanner.db")
def hunt_export(session_id: int, output_format: str, output: str | None, db: str) -> None:
    """Export hunt session summary."""
    database = _database(db)
    try:
        session = database.get_hunt_session(session_id)
        if not session:
            raise click.ClickException(f"hunt session {session_id} not found")
        
        phases = database.get_hunt_phases(session_id)
        try:
            findings = database.list_findings(
                limit=10000, program_id=session.get("program_id"))
        except Exception:
            findings = []

        if output_format == "json":
            import json
            data = {
                "session": session,
                "phases": phases,
                "findings": findings,
                "exported_at": _now(),
            }
            content = json.dumps(data, indent=2, default=str)
        else:  # markdown
            content = f"# Hunt Session {session['id']}\n\n"
            content += f"**Name:** {session['name']}\n"
            content += f"**Program ID:** {session['program_id']}\n"
            content += f"**Target:** {session['root_domain']}\n"
            content += f"**Status:** {session['status']}\n"
            content += f"**Current Phase:** {session['current_phase']}\n"
            content += f"**Created:** {session['created_at']}\n"
            content += f"**Updated:** {session['updated_at']}\n"
            if session.get('finished_at'):
                content += f"**Finished:** {session['finished_at']}\n"
            content += "\n## Phases\n\n"
            for p in phases:
                content += f"### {p['name'].title()} ({p['status']})\n"
                content += f"{p['description']}\n\n"
                if p.get('command_hint'):
                    content += f"**Command:** `{p['command_hint']}`\n\n"
                if p.get('result'):
                    content += f"**Result:** {p['result']}\n\n"
                if p.get('error'):
                    content += f"**Error:** {p['error']}\n\n"
            content += "## Findings\n\n"
            if findings:
                content += "| ID | Title | Class | Severity | Target | Status |\n"
                content += "|----|-------|-------|----------|--------|--------|\n"
                for finding in findings:
                    title = str(finding.get("title") or "").replace("|", "\\|")
                    vuln_class = str(finding.get("class") or "").replace("|", "\\|")
                    target = str(finding.get("target") or finding.get("subdomain") or "").replace("|", "\\|")
                    content += (f"| {finding.get('id')} | {title} | {vuln_class} | "
                                f"{finding.get('severity') or ''} | {target} | "
                                f"{finding.get('status') or ''} |\n")
                content += "\n"
            else:
                content += "_No findings recorded for this program._\n\n"
            if session.get('notes'):
                content += "## Notes\n\n"
                content += session['notes'] + "\n"
        
        if output:
            with open(output, 'w', encoding='utf-8') as f:
                f.write(content)
            console.print(f"[green]Exported to {output}[/green]")
        else:
            console.print(content)
    finally:
        _close(database)


@hunt.command("graph")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def hunt_graph(session_id: int, db: str) -> None:
    """Show phase dependencies as a text graph."""
    database = _database(db)
    try:
        session = database.get_hunt_session(session_id)
        if not session:
            raise click.ClickException(f"hunt session {session_id} not found")
        
        phases = database.get_hunt_phases(session_id)
        
        console.print("[bold]Hunt Session Phase Graph[/bold]\n")
        
        # Build a visual representation
        for i, p in enumerate(phases):
            status_icon = {
                "completed": "[green]*[/green]",
                "running": "[yellow]~[/yellow]",
                "failed": "[red]X[/red]",
                "pending": "[dim]o[/dim]",
                "skipped": "[blue]-[/blue]"
            }.get(p["status"], "?")
            
            console.print(f"{status_icon} {p['name']:<10} ({p['status']})")
            if i < len(phases) - 1:
                console.print("  |")
        
        console.print("\n[dim]Phase Dependencies:[/dim]")
        console.print("  recon -> map -> intel -> test -> validate -> report")
        console.print("\n[dim]Module Dependencies:[/dim]")
        for phase_name, modules in PHASE_COMMANDS.items():
            console.print(f"  {phase_name}: {' '.join(modules)}")
    finally:
        _close(database)


@hunt.command("tui")
@click.option("--session", "session_id", type=int, required=True)
@click.option("--db", default="scanner.db")
def hunt_tui(session_id: int, db: str) -> None:
    """Interactive TUI for hunt session navigation."""
    database = _database(db)
    try:
        session = database.get_hunt_session(session_id)
        if not session:
            raise click.ClickException(f"hunt session {session_id} not found")
        
        from rich.panel import Panel
        from rich.table import Table
        
        def show_status():
            phases = database.get_hunt_phases(session_id)
            table = Table(title=f"Hunt Session {session_id} - {session['name']}")
            table.add_column("Phase", style="cyan")
            table.add_column("Status", style="yellow")
            table.add_column("Description")
            
            for p in phases:
                style = {"completed": "green", "running": "yellow", "failed": "red", 
                         "pending": "dim", "skipped": "blue"}.get(p["status"], "white")
                table.add_row(p["name"], f"[{style}]{p['status']}[/{style}]", p["description"])
            
            console.print(table)
            console.print(f"\nTarget: {session['root_domain']}")
            console.print(f"Current Phase: {session['current_phase']}")
            console.print("\n[dim]Commands: [r]un phase, [n]ext, [s]tatus, [q]uit[/dim]")
        
        console.print(Panel("Interactive Hunt Session Manager", title="Hunt TUI"))
        show_status()
        
        while True:
            try:
                cmd = input("\n> ").strip().lower()
                if cmd == 'q':
                    break
                elif cmd == 's':
                    session = database.get_hunt_session(session_id)
                    show_status()
                elif cmd == 'n':
                    phases = database.get_hunt_phases(session_id)
                    for p in phases:
                        if p["status"] in ("pending", "running"):
                            console.print(f"Next: {p['name']} - {p['description']}")
                            console.print(f"Command: {p['command_hint']}")
                            break
                    else:
                        console.print("[green]All phases completed![/green]")
                elif cmd == 'r':
                    session = database.get_hunt_session(session_id)
                    if not session:
                        console.print("[red]Session not found[/red]")
                        continue
                    current = session["current_phase"]
                    console.print(f"Running {current} phase...")
                    database.close()
                    _run_hunt_phase(session_id, current, db)
                    database = _database(db)
                    session = database.get_hunt_session(session_id)
                else:
                    console.print("[red]Unknown command. Use r/n/s/q[/red]")
            except EOFError:
                break
            except KeyboardInterrupt:
                break
    finally:
        _close(database)


@vuln_chain.command("delete")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--id", "chain_id", type=int, required=True)
def vuln_chain_delete(db: str, program_id: int, chain_id: int) -> None:
    """Delete a vulnerability chain."""
    database = _database(db)
    try:
        ok = database.delete_vuln_chain(program_id, chain_id)
        console.print("Deleted" if ok else "Not found")
    finally:
        _close(database)


@monitor.command("delta")
@click.option("--db", default="scanner.db")
@click.argument("scan_id")
def monitor_delta(db: str, scan_id: str) -> None:
    """Show delta report for a scan."""
    from scanner.platform.monitoring import MonitoringEngine

    engine = MonitoringEngine(db)
    report = engine.get_delta_report(scan_id)
    if report:
        console.print(report)
    else:
        console.print("[red]Scan not found or no previous scan to compare[/red]")


@monitor.command("regressions")
@click.option("--db", default="scanner.db")
@click.option("--since", type=float, help="Timestamp to filter from")
@click.option("--limit", default=50, help="Max results")
def monitor_regressions(db: str, since: float | None, limit: int) -> None:
    """List finding regressions."""
    from scanner.platform.monitoring import MonitoringEngine

    engine = MonitoringEngine(db)
    regressions = engine.regression_tracker.get_regressions(since)
    for r in regressions[:limit]:
        console.print(f"{r.finding_hash} | {r.finding_id} | occurrences: {r.occurrences} | "
                      f"first: {time.ctime(r.first_seen)} | last: {time.ctime(r.last_seen)}")


@monitor.command("notify")
@click.option("--channel", type=click.Choice(["console", "email", "webhook", "slack", "teams"]), required=True)
@click.option("--title", required=True)
@click.option("--message", required=True)
@click.option("--severity", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="info")
@click.option("--config", type=click.Path(exists=True), help="Channel config JSON file")
@click.option("--db", default="scanner.db")
def monitor_notify(channel: str, title: str, message: str, severity: str, config: str | None, db: str) -> None:
    """Send a test notification."""
    import asyncio
    import json

    from scanner.platform.monitoring import (  # type: ignore[attr-defined]
        NotificationChannel,
        NotificationConfig,
        NotificationEngine,
        Severity,
    )

    channel_enum = NotificationChannel(channel)
    severity_enum = Severity(severity)

    channel_config = {}
    if config:
        with open(config) as f:
            channel_config = json.load(f)

    async def run():
        engine = NotificationEngine()
        engine.add_channel(NotificationConfig(
            channel=channel_enum,
            config=channel_config,
            severity_filter=[severity_enum],
        ))
        results = await engine.send_notification(title, message, severity_enum)
        for r in results:
            status = "[green]OK[/green]" if r["success"] else "[red]FAILED[/red]"
            console.print(f"{r['channel']}: {status} - {r.get('result', r.get('error'))}")

    asyncio.run(run())

@click.group("mobile")
def mobile() -> None:
    """Mobile (Android APK) security assessment."""


@mobile.command("analyze")
@click.argument("apk_path", type=click.Path(exists=True))
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--no-submit-findings", is_flag=True,
              help="Inspect and persist the app without submitting findings.")
@click.option("--verify-hosts", is_flag=True,
              help="Also verify deep-link domain ownership (assetlinks/AASA; network).")
@click.option("--json-out", default=None, help="Write full result JSON here.")
def mobile_analyze(apk_path: str, db: str, program_id: int,
                   no_submit_findings: bool, verify_hosts: bool,
                   json_out: str | None) -> None:
    """Analyze an APK/AAB/IPA bundle and integrate results into the platform."""
    from ..platform.mobile import MobileEngine

    database = _database(db)
    try:
        engine = MobileEngine.for_program(database, program_id)
        result = engine.analyze_apk(apk_path,
                                     submit_findings=not no_submit_findings,
                                     verify_hosts=verify_hosts)
    finally:
        _close(database)
    console.print(
        f"[bold]{result['package_name']}[/bold] v{result['version_name']} "
        f"targetSdk={result['app'].get('target_sdk')}")
    c = result["counts"]
    console.print(
        f"components={c['components']} exported={c['exported']} "
        f"permissions={c['permissions']} certificates={c['certificates']} "
        f"sdks={c['sdks']} endpoints={c['endpoints']} hosts={c['hosts']} "
        f"secrets={c['secrets']} deep_links={c['deep_links']}")
    for obs in result["observations"]:
        console.print(
            f"  {obs['severity']:8} {obs['vuln_class']:<45} {obs['location']}")
    console.print(
        f"submitted={len(result['submitted'])} promoted={len(result['promoted'])} "
        f"db_app_id={result['db_app_id']} risk={result.get('risk_score')}"
        f"({result.get('risk_band')}) cached={result.get('cached')}")
    if result.get("diff", {}).get("newly_exported_components"):
        console.print("[yellow]newly exported:[/yellow] "
                      + ", ".join(c["name"] for c in result["diff"]["newly_exported_components"]))
    if json_out:
        Path(json_out).write_text(json.dumps(result, indent=2, default=str),
                                  encoding="utf-8")


@mobile.command("inspect")
@click.argument("apk_path", type=click.Path(exists=True))
@click.option("--json-out", default=None)
def mobile_inspect(apk_path: str, json_out: str | None) -> None:
    """Inspect an APK/AAB/IPA without persisting anything."""
    from ..platform.mobile import inspect_app

    app = inspect_app(apk_path)
    payload = app.to_dict()
    if json_out:
        Path(json_out).write_text(json.dumps(payload, indent=2, default=str),
                                  encoding="utf-8")
    console.print(
        f"[bold]{app.package_name}[/bold] label={app.label!r} "
        f"version={app.version_name} ({app.version_code}) "
        f"minSdk={app.min_sdk} targetSdk={app.target_sdk}")
    console.print(
        f"components={len(app.components)} exported={len(app.exported_components)} "
        f"permissions={len(app.permissions)} sdks={len(app.sdks)} "
        f"endpoints={len(app.endpoints)} hosts={len(app.hosts)} "
        f"secrets={len(app.secrets)} deep_links={len(app.deep_links)}")
    for comp in app.exported_components:
        console.print(f"  exported {comp.kind}: {comp.name}")
    for cert in app.certificates:
        console.print(f"  cert[{cert.scheme}] sha256={cert.sha256[:16]}... {cert.subject}")


@mobile.command("apps")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--package", default=None)
@click.option("--limit", type=int, default=200)
def mobile_apps(db: str, program_id: int, package: str | None, limit: int) -> None:
    """List analyzed mobile apps in a program."""
    database = _database(db)
    try:
        rows = database.list_mobile_apps(program_id, package, limit=limit)
    finally:
        _close(database)
    for r in rows:
        console.print(
            f"{r['id']:>4} {r['package_name']:<40} v{r['version_name']:<12} "
            f"target={r['target_sdk']:<5} debuggable={r['debuggable']} "
            f"sha256={str(r['sha256'])[:12]}...")


@mobile.command("components")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, required=True)
@click.option("--exported-only", is_flag=True)
@click.option("--limit", type=int, default=500)
def mobile_components(db: str, program_id: int, exported_only: bool,
                      limit: int) -> None:
    """List mobile components (optionally exported only)."""
    database = _database(db)
    try:
        rows = database.list_mobile_components(
            program_id, exported_only=exported_only, limit=limit)
    finally:
        _close(database)
    for r in rows:
        console.print(
            f"{r['kind']:<16} exported={r['exported']!s:<5} {r['name']} "
            f"perm={r['permission'] or '-'} auth={r['authorities'] or '-'}")


@mobile.command("sbom")
@click.argument("path", type=click.Path(exists=True))
@click.option("--out", default=None, help="Write CycloneDX JSON here (default stdout).")
def mobile_sbom(path: str, out: str | None) -> None:
    """Emit a CycloneDX SBOM for an APK/AAB/IPA."""
    from ..platform.mobile import inspect_app, to_cyclonedx

    payload = json.dumps(to_cyclonedx(inspect_app(path)), indent=2)
    if out:
        Path(out).write_text(payload, encoding="utf-8")
        console.print(f"wrote {out}")
    else:
        console.print(payload)


@mobile.command("sarif")
@click.argument("path", type=click.Path(exists=True))
@click.option("--out", default=None, help="Write SARIF JSON here (default stdout).")
def mobile_sarif(path: str, out: str | None) -> None:
    """Emit SARIF for mobile observations on an APK/AAB/IPA."""
    from ..platform.mobile import analyze, inspect_app, to_sarif

    app = inspect_app(path)
    payload = json.dumps(to_sarif(app, analyze(app)), indent=2)
    if out:
        Path(out).write_text(payload, encoding="utf-8")
        console.print(f"wrote {out}")
    else:
        console.print(payload)


@mobile.command("diff")
@click.argument("old_path", type=click.Path(exists=True))
@click.argument("new_path", type=click.Path(exists=True))
def mobile_diff(old_path: str, new_path: str) -> None:
    """Diff two builds (newly exported surface, permissions, SDKs, signing)."""
    from ..platform.mobile import diff_apps, inspect_app

    result = diff_apps(inspect_app(old_path).to_dict(),
                       inspect_app(new_path).to_dict())
    console.print(json.dumps(result, indent=2))


@mobile.command("pull")
@click.argument("package")
@click.option("--out-dir", default="pulled", show_default=True)
@click.option("--serial", default="")
@click.option("--dry-run", is_flag=True)
@click.option("--analyze", "analyze_pulled", is_flag=True,
              help="After pulling, analyze the APK(s) into a program.")
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None,
              help="Program id (required with --analyze).")
@click.option("--verify-hosts", is_flag=True)
def mobile_pull(package: str, out_dir: str, serial: str, dry_run: bool,
                analyze_pulled: bool, db: str, program_id: int | None,
                verify_hosts: bool) -> None:
    """Pull an installed app's APK(s) from a device/emulator via ADB."""
    from ..platform.mobile import pull_apk

    result = pull_apk(package, out_dir, serial=serial, dry_run=dry_run)
    console.print(json.dumps(result, indent=2))
    if analyze_pulled and not dry_run and result.get("pulled"):
        if program_id is None:
            console.print("[red]--program is required with --analyze[/red]")
            return
        from ..platform.mobile import MobileEngine

        database = _database(db)
        try:
            engine = MobileEngine.for_program(database, program_id)
            for pulled_path in result["pulled"]:
                analyzed = engine.analyze_apk(pulled_path, verify_hosts=verify_hosts)
                console.print(
                    f"analyzed {analyzed['package_name']} v{analyzed['version_name']} "
                    f"risk={analyzed.get('risk_score')}({analyzed.get('risk_band')}) "
                    f"submitted={len(analyzed['submitted'])}")
        finally:
            _close(database)


@mobile.command("frida")
@click.argument("package")
@click.option("--script", "script_name", default="ssl-pinning-bypass", show_default=True)
@click.option("--serial", default="")
@click.option("--timeout", type=int, default=60)
@click.option("--dry-run", is_flag=True)
@click.option("--list-scripts", is_flag=True)
@click.option("--db", default="scanner.db")
@click.option("--program", "program_id", type=int, default=None,
              help="Record the probe result into this program (knowledge/evidence/findings).")
def mobile_frida(package: str, script_name: str, serial: str, timeout: int,
                 dry_run: bool, list_scripts: bool, db: str,
                 program_id: int | None) -> None:
    """Run a Frida probe script against an installed app."""
    from ..platform.mobile import FRIDA_SCRIPTS, run_frida

    if list_scripts:
        console.print("\n".join(sorted(FRIDA_SCRIPTS)))
        return
    result = run_frida(package, script_name, serial=serial,
                       timeout=timeout, dry_run=dry_run)
    console.print(result.get("output") or json.dumps(result, indent=2))
    if program_id is not None and not dry_run and result.get("output"):
        from ..platform.mobile import MobileEngine

        database = _database(db)
        try:
            engine = MobileEngine.for_program(database, program_id)
            recorded = engine.record_dynamic_result(
                package, script_name, result["output"])
            console.print(
                f"recorded: observed={recorded['observed']} "
                f"submitted={bool(recorded.get('submitted'))}")
        finally:
            _close(database)


@mobile.command("devices")
def mobile_devices() -> None:
    """List third-party mobile packages visible via ADB (if connected)."""
    from ..platform.mobile import list_packages, tool_status

    console.print(f"tools: {tool_status()}")
    result = list_packages()
    if not result["available"]:
        console.print(f"[yellow]adb unavailable:[/yellow] {result['error']}")
        return
    for pkg in result["packages"]:
        console.print(pkg)
