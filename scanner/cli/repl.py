"""Typed-command terminal REPL for the security operations console.

Launch with ``python -m scanner.main repl --config scanner/configs/<slug>.yaml``
(or ``--engagement <slug>``). Commands map 1:1 to InteractiveWorkflow methods so
the REPL and the numbered menu share the same engines.
"""

from __future__ import annotations

import shlex
from collections.abc import Callable
from pathlib import Path

from ..core.config import load_config
from ..core.db import Database
from . import display
from .engagement import Engagement, create_engagement, load_engagement
from .workflow import InteractiveWorkflow

HELP = """commands:
  roots                     show in-scope roots
  recon [passive|active|full]
  takeover                  subdomain-takeover sweep (all roots)
  crawl [max_pages]
  api | web | dns | email | network
  report [json|md|html]     render a report
  dashboard                 write HTML dashboard
  health                    platform health
  run <preset>              run a workflow preset
  modules <m1,m2,...>       run specific modules
  history [n] | show <id> | resume <id>
  reference [group]         built-in command reference (no execution)
  help | exit

any other line is run as a native CLI command (e.g. 'db purge --db
workspaces/<slug>/scanner.db --retention-days 90', 'scan takeover --config ...')"""

COMMANDS = {
    "roots", "recon", "takeover", "crawl", "api", "web", "dns", "email",
    "network", "report", "dashboard", "health", "run", "modules", "history",
    "show", "resume", "reference", "commands", "help", "exit", "quit",
}


def _print_result(output_func: Callable[[str], None], name: str, result) -> None:
    if isinstance(result, (dict, list)):
        output_func(f"{name}: {result}")
    else:
        output_func(f"{name}: {result}")


class Repl:
    def __init__(self, engagement: Engagement,
                 input_func: Callable[[str], str] = input,
                 output_func: Callable[[str], None] = print):
        self.eng = engagement
        self.input_func = input_func
        self.output_func = output_func
        self.db = Database(engagement.db_path)
        self.wf = InteractiveWorkflow(self.db, engagement)

    def close(self) -> None:
        self.db.close()

    def dispatch(self, line: str) -> bool:
        """Execute one command line. Returns False to exit the loop."""
        try:
            parts = shlex.split(line)
        except ValueError as exc:
            self.output_func(f"parse error: {exc}")
            return True
        if not parts:
            return True
        cmd, args = parts[0].lower(), parts[1:]
        if cmd in ("exit", "quit"):
            return False
        if cmd == "help":
            self.output_func(HELP)
            return True
        if cmd in ("reference", "commands"):
            from .reference import render
            self.output_func(render(tuple(args)))
            return True
        if cmd not in COMMANDS:
            return self._run_click(parts)
        try:
            result = self._run(cmd, args)
        except Exception as exc:
            self.output_func(f"error: {exc}")
            return True
        if result is not None:
            _print_result(self.output_func, cmd, result)
        return True

    def _run(self, cmd: str, args: list[str]):
        wf = self.wf
        if cmd == "roots":
            return {"roots": self.eng.roots}
        if cmd == "recon":
            mode = args[0] if args else "passive"
            return wf.recon(mode)
        if cmd == "takeover":
            return wf.takeover()
        if cmd == "crawl":
            n = int(args[0]) if args else 50
            return wf.crawl(n)
        if cmd == "api":
            return wf.api_discover()
        if cmd == "web":
            return wf.web()
        if cmd == "dns":
            return wf.dns()
        if cmd == "email":
            return wf.email()
        if cmd == "network":
            return wf.network()
        if cmd == "report":
            fmt = args[0] if args else "json"
            return wf.report(fmt)
        if cmd == "dashboard":
            return wf.dashboard()
        if cmd == "health":
            return wf.health()
        if cmd == "run":
            if not args:
                return "usage: run <preset>"
            return wf.run_preset(args[0])
        if cmd == "modules":
            mods = [m for a in args for m in a.split(",") if m]
            return wf.run_modules(mods)
        if cmd == "history":
            n = int(args[0]) if args else 20
            return wf.run_history(n)
        if cmd == "show":
            return wf.show_run(args[0]) if args else "usage: show <id>"
        if cmd == "resume":
            return wf.resume_run(args[0]) if args else "usage: resume <id>"
        return None

    def _run_click(self, parts: list[str]) -> bool:
        """Pass any non-builtin line through to the real Click CLI."""
        import click

        from ..main import cli
        try:
            cli.main(parts, standalone_mode=False)
        except click.ClickException as exc:
            exc.show()
        except click.exceptions.Exit:
            pass
        except SystemExit:
            pass
        except Exception as exc:
            self.output_func(f"error: {exc}")
        return True

    def loop(self) -> None:
        display.section(f"REPL - {self.eng.slug} ({', '.join(self.eng.roots)})")
        self.output_func("type 'help' for commands, 'exit' to quit")
        while True:
            try:
                line = self.input_func("scanner> ")
            except (EOFError, KeyboardInterrupt):
                self.output_func("")
                break
            if not self.dispatch(line):
                break
        self.close()


def _engagement_for(config_path: str) -> Engagement:
    try:
        return load_engagement(config_path)
    except ValueError:
        cfg = load_config(config_path)
        roots = list(cfg.scope.allow) or list(cfg.authorization.roots)
        if not roots:
            raise ValueError(
                f"config {config_path!r} has no scope/authorization roots; "
                "add in-scope roots first")
        return create_engagement(roots, config_path=config_path,
                                 name=Path(config_path).stem)


def run_repl(config_path: str, *, input_func: Callable[[str], str] = input,
             output_func: Callable[[str], None] = print) -> None:
    engagement = _engagement_for(config_path)
    Repl(engagement, input_func=input_func, output_func=output_func).loop()