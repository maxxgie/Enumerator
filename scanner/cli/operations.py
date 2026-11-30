from __future__ import annotations

import hashlib
import json
from pathlib import Path

import click
from rich.console import Console

from ..core.db import Database
from ..platform.intelligence import IntelStore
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
    from ..platform.evidence import EvidenceStore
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
    from ..platform.evidence import EvidenceStore
    database = _database(db)
    row = EvidenceStore.for_program(database, 0).show(evidence_id)
    console.print(json.dumps(row, indent=2, default=str))
    _close(database)


@evidence.command("verify-chain")
@click.option("--program", "program_id", type=int, default=0)
@click.option("--db", default="scanner.db")
def evidence_verify_chain(program_id: int, db: str) -> None:
    """Verify evidence hashes and the hash-chain linkage."""
    from ..platform.evidence import EvidenceStore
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
    from ..platform.evidence import EvidenceStore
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
            new_path = path + [step]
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