"""Guided, navigable, full interactive console.

Launch with ``python -m scanner.main`` (no arguments).

Level 1 shows the main module categories (Recon & scanning, Access & auth,
Findings & evidence, ...). Pick a category to see only its modules/commands,
pick a command to see its placeholders, type the arguments and it runs for
real. ``..`` goes back, ``reference`` shows the reference for the current
level, ``help`` shows help, ``exit`` quits.
"""

from __future__ import annotations

import json
import os
import shlex
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from collections.abc import Sequence

import click

from typing import cast

from ..core.config import export_config, load_config, validate_config
from ..core.db import Database
from .engagement import Engagement, create_engagement, load_engagement, validate_root
from .reference import PROG, _desc, _full, _iter_leaves
from .workflow import InteractiveWorkflow

STATE_PATH = Path("workspaces") / ".active.json"

# The Targets module (menu #1) - every target/workspace command.
TARGET_MENU: list[tuple[str, str, bool]] = [
    ("show", "show full target details", False),
    ("list", "list known targets (* = active)", False),
    ("use", "switch the active target", True),
    ("new", "create a new target from domains", True),
    ("scope", "show in-scope roots", False),
    ("scope-add", "add in-scope roots (multi)", True),
    ("scope-del", "remove in-scope roots (multi)", True),
    ("scope-set", "replace the in-scope list", True),
    ("exclude", "show excluded roots", False),
    ("exclude-add", "add excluded roots (multi)", True),
    ("exclude-del", "remove excluded roots (multi)", True),
    ("exclude-set", "replace the excluded list", True),
    ("set", "set a target setting", True),
    ("name", "rename the target", True),
    ("history", "show recent runs", False),
    ("resume", "resume a run", True),
]


class _C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    BLUE = "\033[94m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    GREY = "\033[90m"
    RED = "\033[91m"


def _enable_ansi() -> None:
    if os.name == "nt":
        try:
            import colorama
            if hasattr(colorama, "just_fix_windows_console"):
                colorama.just_fix_windows_console()
            else:
                colorama.init()
        except Exception:
            pass


def _run_cli(parts: list[str], output_func: Callable[[str], None]) -> None:
    from ..main import cli
    try:
        cli.main(parts, standalone_mode=False)
    except click.ClickException as exc:
        exc.show()
    except click.exceptions.Exit:
        pass
    except SystemExit:
        pass
    except Exception as exc:  # surface, never crash the console
        output_func(f"error: {exc}")


HELP = """target workspace (work from anywhere):
  target [domain...]   show the active target, or create one from a domain
  target show          full target details (scope, limits, paths)
  target scope [add|del|set <root...>]   show or edit in-scope roots (multi)
  target exclude [add|del|set <root...>] show or edit excluded roots (multi)
  target set <key> <value>           set rate_limit_global|rate_limit_per_host|
                                     concurrency|recon_mode|crawl_max_pages
  target name <new-name>             rename the target/program
  targets              list known targets (* = active)
  use <slug>           switch the active target
  new <domain...>      create a new engagement and make it active
  history [n]          show recent runs for the active target
  resume <run_id>      resume a run for the active target

navigation:
  <number>|<name>   select a module category or command
  ..                go back one level
  reference [path]  full command reference for the current level
  help              this help
  exit              quit

when you pick a command you are shown its placeholders; type the arguments
(e.g. --mode passive) and press Enter to run it for real - the active target's
--config/--db/--program are filled in automatically. Press Enter with no
arguments to run with defaults; 'cancel' aborts."""

# Top-level commands grouped into navigable categories. Unlisted names fall
# into "Other" so nothing is ever hidden.
CATEGORIES: list[tuple[str, tuple[str, ...]]] = [
    ("Recon & scanning", (
        "recon", "scan", "workflow", "crawl", "js", "http", "tech",
        "web-intel", "network", "cloud", "storage", "parameters", "graphql",
        "historical", "browser", "intel", "intelligence", "api", "email",
        "asset")),
    ("Access & auth", ("access", "auth")),
    ("Findings & evidence", (
        "findings", "evidence", "validate", "vuln", "attack-paths",
        "timeline", "claim", "fingerprints")),
    ("Reporting & quality", (
        "report", "reports", "dashboard", "analytics", "quality")),
    ("Platform & operations", (
        "db", "config", "program", "engagement", "schedule", "queue",
        "tasks", "worker", "serve", "gui", "platform", "apikey", "kb",
        "health", "interactive", "assess")),
    ("Console", ("reference", "repl", "shell")),
]


def _grouped(names: list[str]) -> list[tuple[str, list[str]]]:
    """Return (category, ordered names) covering every name exactly once."""
    seen: set[str] = set()
    out: list[tuple[str, list[str]]] = []
    for title, members in CATEGORIES:
        present = [n for n in members if n in names and n not in seen]
        seen.update(present)
        if present:
            out.append((title, present))
    rest = [n for n in names if n not in seen]
    if rest:
        out.append(("Other", rest))
    return out


class Guide:
    def __init__(self, input_func: Callable[[str], str] = input,
                 output_func: Callable[[str], None] = print) -> None:
        self.input_func = input_func
        self.output_func = output_func
        self.path: list[str] = []
        self.category: str | None = None
        self._flat: list[str] = []
        self.eng: Engagement | None = None
        self.color = output_func is print and sys.stdout.isatty()
        if self.color:
            _enable_ansi()

    # -- engagement / target workspace ---------------------------------
    def _wf(self) -> InteractiveWorkflow:
        if self.eng is None:
            raise ValueError("no active target; use 'new <domain>' or 'use <slug>'")
        return InteractiveWorkflow(Database(self.eng.db_path), self.eng)

    def _save_active(self) -> None:
        if self.eng is None:
            return
        STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        STATE_PATH.write_text(json.dumps({
            "config_path": self.eng.config_path,
            "db_path": self.eng.db_path,
        }))

    def _load_active(self) -> bool:
        try:
            data = json.loads(STATE_PATH.read_text())
            self.eng = load_engagement(data["config_path"], data.get("db_path"))
            return True
        except Exception:
            self.eng = None
            return False

    def _set_engagement(self, eng: Engagement) -> None:
        self.eng = eng
        self._save_active()
        self._out(self._c(
            f"target set: {eng.slug}  roots={', '.join(eng.roots)}  "
            f"program={eng.program_id}  db={eng.db_path}", _C.GREEN))

    def _target_command(self, args: list[str]) -> None:
        if not args:
            self._show_target()
            return
        sub = args[0].lower()
        rest = args[1:]
        if sub in ("show", "details", "info"):
            self._show_target()
            return
        if sub in ("new", "use"):
            if not rest:
                prompted = self._prompt_target(sub)
                if prompted is None:
                    return
                rest = prompted
            self._target_builtin(sub, rest)
            return
        if sub == "scope":
            self._scope_command(rest, allow=True)
            return
        if sub == "exclude":
            self._scope_command(rest, allow=False)
            return
        if sub == "set":
            self._set_detail(rest)
            return
        if sub == "name":
            self._rename(rest)
            return
        # otherwise treat the arguments as target domains to create
        self._set_engagement(create_engagement(args, name=args[0]))

    def _prompt_target(self, sub: str) -> list[str] | None:
        if sub == "use":
            self._list_targets()
            try:
                slug = self.input_func(self._c("slug> ", _C.CYAN + _C.BOLD)).strip()
            except (EOFError, KeyboardInterrupt):
                self._out("")
                return None
            return [slug] if slug else None
        try:
            line = self.input_func(self._c("domain(s)> ", _C.CYAN + _C.BOLD)).strip()
        except (EOFError, KeyboardInterrupt):
            self._out("")
            return None
        return shlex.split(line) or None

    def _show_target(self) -> None:
        if self.eng is None:
            self._out(self._c("no active target; use 'new <domain>'", _C.GREY))
            return
        e = self.eng
        cfg = load_config(e.config_path)
        allow = list(cfg.scope.allow)
        exclude = list(cfg.scope.exclude)
        s = cfg.settings
        self._out(self._c("TARGET", _C.YELLOW + _C.BOLD))
        self._out(f"  name        : {e.name}")
        self._out(f"  slug        : {e.slug}")
        self._out(f"  program_id  : {e.program_id}")
        self._out(f"  roots       : {', '.join(e.roots)}")
        self._out(f"  scope.allow : {', '.join(allow) or '-'}")
        self._out(f"  scope.exclude: {', '.join(exclude) or '-'}")
        self._out(f"  rate_limit  : global={s.rate_limit_global} host={s.rate_limit_per_host}")
        self._out(f"  concurrency : {s.concurrency}")
        self._out(f"  recon_mode  : {s.recon_mode}")
        self._out(f"  db          : {e.db_path}")
        self._out(f"  config      : {e.config_path}")

    def _scope_command(self, args: list[str], *, allow: bool) -> None:
        label = "scope" if allow else "exclude"
        if not self.eng:
            self._out(self._c("no active target", _C.GREY))
            return
        if not args:
            cfg = load_config(self.eng.config_path)
            values = cfg.scope.allow if allow else cfg.scope.exclude
            self._out(f"{label}: {', '.join(values) or '-'}")
            return
        action, values = args[0].lower(), args[1:]
        if action not in ("add", "del", "set") or (action != "set" and not values):
            self._out(f"usage: target {label} add|del|set <root> [root...]")
            return
        try:
            roots = [validate_root(v) for v in values]
        except ValueError as exc:
            self._out(self._c(f"error: {exc}", _C.RED))
            return
        if action == "set":
            roots = list(dict.fromkeys(roots))
        db = Database(self.eng.db_path)
        try:
            kind = "allow" if allow else "deny"
            if action == "set":
                for rule in db.list_scope_rules(self.eng.program_id):
                    if (rule.get("kind") or "allow").lower() == kind:
                        db.remove_scope_rule(self.eng.program_id, rule["id"])
                action = "add"
                values = roots
            if action == "add":
                for root in roots:
                    ttype = "wildcard" if root.startswith("*.") else "domain"
                    db.add_scope_rule(self.eng.program_id, kind, ttype, root,
                                      source="cli")
            else:
                for root in roots:
                    for rule in db.list_scope_rules(self.eng.program_id):
                        if (rule["value"] == root
                                and (rule.get("kind") or "allow").lower() == kind):
                            db.remove_scope_rule(self.eng.program_id, rule["id"])
        finally:
            db.close()
        data = load_config(self.eng.config_path).model_dump()
        bucket = data["scope"]["allow" if allow else "exclude"]
        if action == "add":
            for root in roots:
                if root not in bucket:
                    bucket.append(root)
        else:
            for root in roots:
                if root in bucket:
                    bucket.remove(root)
        export_config(validate_config(data), self.eng.config_path)
        self.eng.roots = list(load_config(self.eng.config_path).scope.allow)
        self._save_active()
        self._out(self._c(f"{label} {args[0]}: {', '.join(roots)}", _C.GREEN))

    def _set_detail(self, args: list[str]) -> None:
        if not self.eng:
            self._out(self._c("no active target", _C.GREY))
            return
        if len(args) < 2:
            self._out("usage: target set <key> <value>  "
                      "(rate_limit_global|rate_limit_per_host|concurrency|"
                      "recon_mode|crawl_max_pages)")
            return
        key, value = args[0], args[1]
        data = load_config(self.eng.config_path).model_dump()
        settings = data["settings"]
        if key not in settings:
            self._out(self._c(f"unknown setting: {key}", _C.RED))
            return
        if key in ("concurrency", "crawl_max_pages"):
            settings[key] = int(value)
        elif key.startswith("rate_limit"):
            settings[key] = float(value)
        else:
            settings[key] = value
        export_config(validate_config(data), self.eng.config_path)
        self._out(self._c(f"{key} = {settings[key]}", _C.GREEN))

    def _rename(self, args: list[str]) -> None:
        if not self.eng or not args:
            self._out("usage: target name <new-name>")
            return
        db = Database(self.eng.db_path)
        try:
            db.update_program(self.eng.program_id, name=args[0])
        finally:
            db.close()
        self.eng.name = args[0]
        self._save_active()
        self._out(self._c(f"name = {args[0]}", _C.GREEN))

    def _list_targets(self) -> None:
        configs = sorted(Path("scanner/configs").glob("*.yaml"))
        if not configs:
            self._out(self._c("no targets yet; use 'new <domain>'", _C.GREY))
            return
        for cfg in configs:
            mark = "*" if self.eng and self.eng.config_path == str(cfg) else " "
            self._out(f" {mark} {cfg.stem}")

    def _target_builtin(self, head: str, args: list[str]) -> bool:
        if head == "target":
            self._target_command(args)
            return True
        if head == "targets":
            self._list_targets()
            return True
        if head == "use":
            if not args:
                args = self._prompt_target("use") or []
            if not args:
                return True
            try:
                self._set_engagement(load_engagement(
                    Path("scanner/configs") / f"{args[0]}.yaml"))
            except Exception as exc:
                self._out(self._c(f"error: {exc}", _C.RED))
            return True
        if head == "new":
            if not args:
                args = self._prompt_target("new") or []
            if not args:
                return True
            try:
                self._set_engagement(create_engagement(args, name=args[0]))
            except Exception as exc:
                self._out(self._c(f"error: {exc}", _C.RED))
            return True
        if head == "history":
            try:
                self._out(str(self._wf().run_history(int(args[0]) if args else 20)))
            except Exception as exc:
                self._out(self._c(f"error: {exc}", _C.RED))
            return True
        if head == "resume":
            if not args:
                self._out("usage: resume <run_id>")
                return True
            try:
                self._out(str(self._wf().resume_run(args[0])))
            except Exception as exc:
                self._out(self._c(f"error: {exc}", _C.RED))
            return True
        return False

    # -- output helpers -------------------------------------------------
    def _c(self, text: str, *codes: str) -> str:
        if not self.color or not codes:
            return text
        return "".join(codes) + text + _C.RESET

    def _out(self, text: str = "") -> None:
        self.output_func(text)

    def _banner(self) -> None:
        if not self.color:
            self._out("=" * 72)
            self._out(" SCANNER - interactive bug-bounty console")
            self._out("=" * 72)
            return
        bar = "═" * 68
        self._out(self._c(f"╔{bar}╗", _C.BLUE))
        self._out(self._c("║", _C.BLUE) + " " +
                  self._c("SCANNER", _C.YELLOW + _C.BOLD) + "  " +
                  self._c("interactive bug-bounty console", _C.CYAN) +
                  " " * 4 + self._c("║", _C.BLUE))
        self._out(self._c(f"╚{bar}╝", _C.BLUE))

    # -- node helpers ---------------------------------------------------
    def _node(self) -> click.Command:
        from ..main import cli
        node: click.Group = cast(click.Group, cli)
        for part in self.path:
            node = cast(click.Group, node.commands[part])
        return node

    def _root(self) -> click.Group:
        from ..main import cli
        return cli

    # -- rendering ------------------------------------------------------
    def _render(self) -> None:
        if not self.path and self.category is None:
            self._render_categories()
        elif not self.path:
            self._render_category()
        else:
            self._render_group()

    def _render_categories(self) -> None:
        self._banner()
        if self.eng:
            self._out(self._c(
                f"target: {self.eng.slug}  ({', '.join(self.eng.roots)})",
                _C.GREEN))
        else:
            self._out(self._c(
                "target: none - open Targets, then 'new'", _C.YELLOW))
        entries: list[tuple[str, int]] = [("Targets", len(TARGET_MENU))]
        entries += [(t, len(m)) for t, m in _grouped(sorted(self._root().commands))]
        self._out(self._c("MAIN MODULES", _C.YELLOW + _C.BOLD))
        for i, (title, count) in enumerate(entries, 1):
            self._out(f"  {self._c(str(i), _C.CYAN + _C.BOLD)}. "
                      f"{self._c(title, _C.YELLOW)} "
                      f"{self._c(f'({count})', _C.GREY)}")
        self._out(self._c("select module number/name, 'exit' quit", _C.GREY))

    def _render_category(self) -> None:
        if self.category == "__targets__":
            self._render_targets_menu()
            return
        root = self._root()
        groups = _grouped(sorted(root.commands))
        members: list[str] = []
        for title, names in groups:
            if title == self.category:
                members = names
                break
        self._out(self._c(f"{PROG} {self._c(self.category or '', _C.BLUE + _C.BOLD)}",
                          _C.BLUE))
        self._flat = members
        for i, name in enumerate(members, 1):
            cmd = root.commands[name]
            kind = "group" if isinstance(cmd, click.Group) else "cmd"
            self._out(f"  {self._c(str(i), _C.CYAN + _C.BOLD)}. "
                      f"{self._c(name, _C.GREEN)} "
                      f"{self._c(f'[{kind}]', _C.GREY)}  {_desc(cmd, name)}")
        self._out(self._c("select number/name, '..' back, 'reference' here, 'exit' quit",
                          _C.GREY))

    def _render_targets_menu(self) -> None:
        self._out(self._c("Targets", _C.BLUE + _C.BOLD))
        self._flat = [k for k, _, _ in TARGET_MENU]
        for i, (key, desc, _needs) in enumerate(TARGET_MENU, 1):
            self._out(f"  {self._c(str(i), _C.CYAN + _C.BOLD)}. "
                      f"{self._c(key, _C.GREEN)}  {desc}")
        self._out(self._c("select number/name, '..' back, 'exit' quit", _C.GREY))

    def _run_target_menu(self, key: str, args: list[str]) -> None:
        needs = next((n for k, _, n in TARGET_MENU if k == key), False)
        if needs and not args:
            try:
                line = self.input_func(self._c("args> ", _C.CYAN + _C.BOLD)).strip()
            except (EOFError, KeyboardInterrupt):
                self._out("")
                return
            if line.lower() in ("cancel", "..", "back"):
                return
            try:
                args = shlex.split(line)
            except ValueError as exc:
                self._out(self._c(f"parse error: {exc}", _C.RED))
                return
        if key == "show":
            self._show_target()
        elif key == "list":
            self._list_targets()
        elif key == "use":
            self._target_builtin("use", args)
        elif key == "new":
            self._target_builtin("new", args)
        elif key == "scope":
            self._scope_command([], allow=True)
        elif key == "scope-add":
            self._scope_command(["add", *args], allow=True)
        elif key == "scope-del":
            self._scope_command(["del", *args], allow=True)
        elif key == "scope-set":
            self._scope_command(["set", *args], allow=True)
        elif key == "exclude":
            self._scope_command([], allow=False)
        elif key == "exclude-add":
            self._scope_command(["add", *args], allow=False)
        elif key == "exclude-del":
            self._scope_command(["del", *args], allow=False)
        elif key == "exclude-set":
            self._scope_command(["set", *args], allow=False)
        elif key == "set":
            self._set_detail(args)
        elif key == "name":
            self._rename(args)
        elif key == "history":
            self._target_builtin("history", args)
        elif key == "resume":
            self._target_builtin("resume", args)

    def _render_group(self) -> None:
        node = self._node()
        self._out(self._c(f"{PROG} {' '.join(self.path)}", _C.BLUE + _C.BOLD))
        if not isinstance(node, click.Group):
            return
        self._flat = sorted(node.commands)
        for i, name in enumerate(self._flat, 1):
            cmd = node.commands[name]
            kind = "group" if isinstance(cmd, click.Group) else "cmd"
            full = f"{' '.join(self.path)} {name}".strip()
            self._out(f"  {self._c(str(i), _C.CYAN + _C.BOLD)}. "
                      f"{self._c(name, _C.GREEN)} "
                      f"{self._c(f'[{kind}]', _C.GREY)}  {_desc(cmd, full)}")
        self._out(self._c("select number/name, '..' back, 'reference' here, 'exit' quit",
                          _C.GREY))

    # -- loop -----------------------------------------------------------
    def loop(self) -> None:
        if self.eng is None:
            self._load_active()
        if self.eng is None:
            self._out(self._c(
                "no active target - use 'new <domain>' or 'use <slug>'", _C.YELLOW))
        while True:
            self._render()
            try:
                line = self.input_func(self._c("guide> ", _C.CYAN + _C.BOLD))
            except (EOFError, KeyboardInterrupt):
                self._out("")
                break
            if not self._dispatch(line):
                break

    def _dispatch(self, line: str) -> bool:
        try:
            parts = shlex.split(line)
        except ValueError as exc:
            self._out(self._c(f"parse error: {exc}", _C.RED))
            return True
        if not parts:
            return True
        head = parts[0].lower()
        if head in ("exit", "quit"):
            return False
        if head == "..":
            if self.path:
                self.path.pop()
            elif self.category is not None:
                self.category = None
            return True
        if head == "help":
            self._out(HELP)
            return True
        if self._target_builtin(head, parts[1:]):
            return True
        if head in ("reference", "ref"):
            self._reference_here()
            return True

        # Level 1: category menu.
        if not self.path and self.category is None:
            return self._select_category(" ".join(parts))

        node = self._node()
        if not isinstance(node, click.Group):
            return True
        if self.category == "__targets__":
            names = self._flat
            key: str | None = None
            if parts[0].isdigit():
                idx = int(parts[0]) - 1
                if 0 <= idx < len(names):
                    key = names[idx]
            elif parts[0] in names:
                key = parts[0]
            if key is None:
                self._out(self._c(f"no such target command: {parts[0]}", _C.RED))
                return True
            self._run_target_menu(key, parts[1:])
            return True
        names = self._flat or sorted(node.commands)
        target: str | None = None
        if parts[0].isdigit():
            idx = int(parts[0]) - 1
            if 0 <= idx < len(names):
                target = names[idx]
        elif parts[0] in node.commands:
            target = parts[0]
        if target is None:
            self._out(self._c(f"no such command: {parts[0]}", _C.RED))
            return True

        cmd_obj = node.commands[target]
        newpath = [*self.path, target]
        if isinstance(cmd_obj, click.Group):
            self.path = newpath
            return True
        self._run_leaf(newpath, cmd_obj)
        return True

    def _select_category(self, token: str) -> bool:
        if token.isdigit():
            idx = int(token) - 1
            if idx == 0:
                self.category = "__targets__"
                return True
            groups = _grouped(sorted(self._root().commands))
            if 0 <= idx - 1 < len(groups):
                self.category = groups[idx - 1][0]
                return True
        if token.lower() in ("target", "targets"):
            self.category = "__targets__"
            return True
        for title, _ in _grouped(sorted(self._root().commands)):
            if title.lower() == token.lower():
                self.category = title
                return True
        self._out(self._c(f"no such module: {token}", _C.RED))
        return True

    def _reference_here(self) -> None:
        from .reference import render
        if self.path:
            self._out(render(tuple(self.path)))
        elif self.category == "__targets__":
            for key, desc, _n in TARGET_MENU:
                self._out(self._c(f"{key} - {desc}", _C.YELLOW))
        elif self.category is not None:
            root = self._root()
            for title, members in _grouped(sorted(root.commands)):
                if title == self.category:
                    for name in members:
                        cmd = root.commands[name]
                        if isinstance(cmd, click.Group):
                            for path, leaf in _iter_leaves(cmd, name):
                                self._out(self._c(_full(path, leaf), _C.YELLOW))
                        else:
                            self._out(self._c(_full(name, cmd), _C.YELLOW))
        else:
            self._out(render(()))

    def _run_leaf(self, newpath: list[str], cmd_obj: click.Command) -> None:
        self._out(self._c(_full(" ".join(newpath), cmd_obj), _C.YELLOW))
        try:
            argline = self.input_func(self._c("args> ", _C.CYAN + _C.BOLD)).strip()
        except (EOFError, KeyboardInterrupt):
            self._out("")
            return
        if argline.lower() in ("cancel", "..", "back"):
            return
        try:
            argv = shlex.split(argline)
        except ValueError as exc:
            self._out(self._c(f"parse error: {exc}", _C.RED))
            return
        self._exec([*newpath, *argv])

    def _exec(self, parts: list[str]) -> None:
        stop = self._start_spinner()
        try:
            _run_cli(self._inject(parts), self.output_func)
        finally:
            self._stop_spinner(stop)

    def _inject(self, parts: list[str]) -> list[str]:
        """Prepend the active target's --config/--db/--program when accepted."""
        if self.eng is None:
            return parts
        from ..main import cli
        node: click.Command = cli
        for token in parts:
            if isinstance(node, click.Group) and token in node.commands:
                node = node.commands[token]
            else:
                break
        flags: set[str] = set()
        for param in getattr(node, "params", []):
            if isinstance(param, click.Option):
                flags.update(param.opts)
        out = list(parts)

        def present(flag: str) -> bool:
            return any(a == flag or a.startswith(flag + "=") for a in parts)

        if "--config" in flags and not present("--config"):
            out += ["--config", self.eng.config_path]
        if "--db" in flags and not present("--db"):
            out += ["--db", self.eng.db_path]
        if "--program" in flags and not present("--program"):
            out += ["--program", str(self.eng.program_id)]
        return out

    def _start_spinner(self):
        if not (self.color and sys.stdout.isatty()):
            return None
        event = threading.Event()

        def spin() -> None:
            frames = "|/-\\"
            i = 0
            while not event.is_set():
                sys.stdout.write("\r" + self._c(f"  {frames[i % 4]} running...",
                                                _C.GREEN))
                sys.stdout.flush()
                i += 1
                time.sleep(0.08)
            sys.stdout.write("\r" + " " * 30 + "\r")
            sys.stdout.flush()

        thread = threading.Thread(target=spin, daemon=True)
        thread.start()
        return event, thread

    def _stop_spinner(self, handle) -> None:
        if handle:
            event, thread = handle
            event.set()
            thread.join(timeout=1)


def run_guide(*, input_func: Callable[[str], str] = input,
              output_func: Callable[[str], None] = print) -> None:
    Guide(input_func=input_func, output_func=output_func).loop()