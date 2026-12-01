"""Auto-generated CLI command reference.

Walks the live Click command tree so the reference stays synchronized as
commands are added or changed. Renders the full executable command with
placeholders (never example values) plus a one-line description. Nothing here
executes a command.
"""

from __future__ import annotations

from collections.abc import Iterator

import click

DIVIDER = "-" * 72
PROG = "python -m scanner.main"

# One-line descriptions for commands that ship without a docstring. Used only as
# a fallback so the reference is complete; commands with docstrings win.
FALLBACK: dict[str, str] = {
    "claim init": "Create a new takeover claim canary.",
    "claim list": "List existing takeover claims.",
    "claim register": "Register a claim for a confirmed takeover.",
    "claim verify": "Verify a claim canary is still controlled.",
    "config backup": "Back up the active configuration file.",
    "config export": "Export the configuration to a file.",
    "config profile": "Show the active configuration profile.",
    "config show": "Print the resolved configuration.",
    "config validate": "Validate the configuration file.",
    "db backup": "Back up the database to a file.",
    "db decrypt": "Decrypt a database artifact.",
    "db encrypt": "Encrypt a database artifact.",
    "db health": "Report database health and integrity.",
    "db purge": "Purge scan data older than the specified retention period.",
    "db restore": "Restore the database from a backup file.",
    "db stats": "Show database table statistics.",
    "engagement init": "Initialize a new engagement workspace.",
    "fingerprints list": "List the loaded takeover fingerprints.",
    "intelligence changes": "Show intelligence changes over time.",
    "intelligence collect": "Collect intelligence records for a program.",
    "intelligence graph": "Render the intelligence relationship graph.",
    "intelligence ingest": "Ingest external intelligence data.",
    "intelligence report": "Render an intelligence summary report.",
    "intelligence score": "Score intelligence records by risk.",
    "intelligence show": "Show a single intelligence record.",
    "program export": "Export a program and its scope to a file.",
    "program history": "Show scan history for a program.",
    "program init": "Create a new bug bounty program.",
    "program list": "List all programs.",
    "program member add": "Add a member to a program with a role.",
    "program note add": "Add a note to a program.",
    "program note list": "List notes on a program.",
    "program scope add": "Add an in-scope asset to a program.",
    "program scope list": "List a program's scope rules.",
    "program scope remove": "Remove a scope rule from a program.",
    "program set-status": "Set a program's lifecycle status.",
    "program show": "Show a program and its scope.",
    "report dashboard": "Write an HTML dashboard report.",
    "scan crawl": "Crawl a target and collect pages and parameters.",
    "scan full": "Run the full scan pipeline against a target.",
    "scan intelligence": "Build intelligence records from a scan.",
    "scan recon": "Run reconnaissance against a target root.",
    "scan report": "Render a scan report in the chosen format.",
    "scan security all": "Run every security check module.",
    "scan security auth": "Run authentication security checks.",
    "scan security authz": "Run authorization (access control) checks.",
    "scan security cors": "Run CORS misconfiguration checks.",
    "scan security csp": "Run Content-Security-Policy checks.",
    "scan security disclosure": "Run information disclosure checks.",
    "scan security headers": "Run HTTP security header checks.",
    "scan security misconfig": "Run general misconfiguration checks.",
    "scan security tls": "Run TLS configuration checks.",
    "scan takeover": "Run the subdomain takeover sweep.",
    "schedule add": "Add a scheduled task to the database.",
    "schedule enable": "Enable or disable a scheduled task.",
    "schedule list": "List scheduled tasks.",
    "schedule rm": "Delete a scheduled task.",
    "tasks enqueue": "Enqueue a task onto the queue.",
    "tasks schedule-add": "Add a cron-style scheduled task.",
    "tasks schedule-list": "List scheduled tasks.",
    "tasks stats": "Show task queue statistics.",
    "tasks worker": "Run a queue worker loop.",
    "workflow crawl": "Run the crawl workflow module.",
    "workflow full": "Run the full workflow preset.",
    "workflow intelligence": "Run the intelligence workflow module.",
    "workflow recon": "Run the reconnaissance workflow module.",
    "workflow report": "Run the reporting workflow module.",
    "workflow status": "Show workflow run status.",
    "workflow takeover": "Run the takeover workflow module.",
}


def _opt_placeholder(opt: click.Option) -> str:
    name = next((o for o in opt.opts if o.startswith("--")), opt.opts[0])
    if getattr(opt, "is_flag", False):
        return name
    meta = opt.metavar or (opt.name or "value").upper()
    return f"{name} <{meta}>"


def _arg_placeholder(arg: click.Argument) -> str:
    meta = arg.metavar or (arg.name or "value").upper()
    return f"<{meta}>"


def _full(path: str, cmd: click.Command) -> str:
    parts = [PROG, path]
    for p in cmd.params:
        if isinstance(p, click.Argument):
            parts.append(_arg_placeholder(p))
    for p in cmd.params:
        if isinstance(p, click.Option):
            parts.append(_opt_placeholder(p))
    return " ".join(parts)


def _desc(cmd: click.Command, path: str) -> str:
    text = (cmd.get_short_help_str(limit=300) or "").strip()
    if not text:
        text = (cmd.help or "").strip()
    if text:
        return text.splitlines()[0].strip()
    return FALLBACK.get(path, "(no description)")


def _iter_leaves(group: click.Group, base: str) -> Iterator[tuple[str, click.Command]]:
    for name in sorted(group.commands):
        cmd = group.commands[name]
        path = f"{base} {name}".strip()
        if isinstance(cmd, click.Group):
            yield from _iter_leaves(cmd, path)
        else:
            yield path, cmd


def render(section: tuple[str, ...] = (), prog: str = PROG) -> str:
    from ..main import cli

    lines: list[str] = []
    if not section:
        for name in sorted(cli.commands):
            cmd = cli.commands[name]
            entry = (f"{prog} {name} [command]" if isinstance(cmd, click.Group)
                     else _full(name, cmd))
            lines.append(entry)
            lines.append(_desc(cmd, name))
            lines.append(DIVIDER)
        lines.append("use 'reference <group>' to list every command in a group")
        return "\n".join(lines)

    target: click.Command = cli
    base = ""
    for part in section:
        nxt = target.commands.get(part) if isinstance(target, click.Group) else None
        if nxt is None:
            return f"unknown section: {' '.join(section)}"
        target = nxt
        base = f"{base} {part}".strip()

    if isinstance(target, click.Group):
        entries = list(_iter_leaves(target, base))
        if not entries:
            lines.append(f"(no commands under {prog} {base})")
        for path, cmd in entries:
            lines.append(_full(path, cmd))
            lines.append(_desc(cmd, path))
            lines.append(DIVIDER)
    else:
        lines.append(_full(base, target))
        lines.append(_desc(target, base))
        lines.append(DIVIDER)
    return "\n".join(lines)