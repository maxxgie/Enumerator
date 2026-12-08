from __future__ import annotations

import hashlib
import json
from pathlib import Path

import click
from rich.console import Console

from ..core.db import Database
from ..platform.intel import IntelStore
from ..reporting.report import Report
from ..reporting.reporting import ReportPlatform
from ..risk.findings import FindingWorkflow, WorkflowError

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
    console.print(
        f"[bold]Finding {row['id']}[/bold] {row['subdomain']} "
        f"service={row['service'] or '-'} target={row['target'] or '-'}"
    )
    console.print(
        f"status={row['status']} workflow={row['workflow_status']} "
        f"severity={row['severity']} confidence={row.get('confidence', '-')} "
        f"http={row.get('http_status', '-')}"
    )
    console.print(
        f"assignee={row['assignee'] or '-'} team={row['team'] or '-'} "
        f"due={row['due_at'] or '-'} sla={row['sla_state'] or '-'}"
    )


def _result_from_finding(row: dict) -> dict:
    return {
        "subdomain": row["subdomain"],
        "service": row["service"],
        "matched_service": row["service"],
        "final_target": row["target"],
        "status": row["status"],
        "confidence": row["confidence"],
        "http_status": row["http_status"],
        "risk": {"severity": row["severity"]},
        "proof": {
            "level": "confirmed" if row["status"] == "vulnerable" else "probable",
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
    _finding_or_fail(database, finding_id)
    cfg = load_config(config).model_dump()
    program_id = database.get_finding(finding_id)["program_id"] or 1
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
    for row in KBStore.for_program(database, program_id or 0, cfg).search(
            query, kind=kind, tag=tag, program_id=program_id):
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
@click.option("--db", default="scanner.db")
def historical_urls(program_id: int, job_id: int | None, db: str) -> None:
    """List archived crawled URLs."""
    database = _database(db)
    for row in database.list_crawl_urls(program_id, job_id):
        console.print(f"{row['id']:<6} {row['status']} {row['url']}")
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
                f"asset={h['asset_value'] or '-'} reason={h['reason']}")
    else:
        if hold_id is None:
            _close(database)
            raise click.ClickException("--hold-id is required for remove")
        ok = database.remove_legal_hold(hold_id)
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