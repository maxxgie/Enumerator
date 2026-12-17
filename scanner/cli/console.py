"""Persistent interactive console session for the Enumerator platform.

This is the terminal front-end described by the platform UX: launch
``enumerator`` (or ``enumerator console``) once and remain in a session
that holds the loaded configuration, one open database connection, the
active program/user context, and the command history.  Every existing
Click command runs unchanged inside the session (``scan full ...``,
``program list``, ``findings ...``, ``tasks stats``, ...); the session
only *injects* its ``--config``/``--db``/``--program``/``--user-id``
values into commands that accept them and the caller did not pass them
explicitly — the same convention the guided menu uses for engagements.

Built-in session commands (never shadowed by CLI groups of the same
name — the CLI group remains reachable as e.g. ``tasks stats``):

* ``help``                 this text
* ``status``               session, config, database and context summary
* ``version``              product version + resolved runtime paths
* ``history [n]``          commands run in this session
* ``clear``                clear the terminal
* ``reload``               reload the config file into the session
* ``use program <id|none>`` / ``use user <id|none>``
* ``use db <path>``        switch the session database (reconnects)
* ``use config <path>``    switch + reload the session config
* ``guide``                open the numbered guided menu (returns here)
* ``reference [path...]``  built-in command reference (no execution)
* ``tasks``                task-queue statistics for the session database
* ``exit`` / ``quit``      leave the console (session state is saved)

Anything else is passed through to the real CLI with session values
injected.  ``console`` itself is refused inside a session (no nesting).
The engine-scoped ``repl``/``shell`` commands and the guided menu keep
their existing behaviour; the console is the database-backed,
engagement-independent session layer around them.
"""

from __future__ import annotations

import os
import shlex
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import click

from ..core.config import Config, load_config
from ..core.db import Database
from ..core.paths import default_config_path, default_db_path, describe_paths, user_log_dir
from ..version import PRODUCT_NAME, VERSION

BUILTINS = (
    "help", "status", "version", "history", "clear", "reload", "use",
    "tasks", "guide", "menu", "reference", "commands", "exit", "quit",
)

HELP = """session commands:
  help | version | status           help, version/paths, session summary
  history [n]                        commands run this session
  clear | reload                     clear screen / reload config file
  use program <id|none>             set/clear the active program context
  use user <id|none>                set/clear the active user context
  use db <path>                     switch + reconnect the session database
  use config <path>                 switch + reload the session config
  guide                              numbered guided menu (exit returns here)
  reference [group ...]              built-in command reference
  tasks                              task-queue statistics (session db)
  exit | quit                        leave the console

every other line runs the real CLI with this session's --db/--config
(and --program/--user-id when set) injected, e.g.:
  program list
  scan full example.com
  findings list
  tasks enqueue --name nightly --queue default
  check-update
type 'reference' for the full command list, or '<command> --help'.
output is green in interactive terminals (ENUMERATOR_COLOR=never disables,
ENUMERATOR_COLOR=always forces; piped output is never colored)."""

PROMPT = "Enumerator > "

ANSI_GREEN = "\x1b[32m"
ANSI_RESET = "\x1b[0m"


def color_enabled_for(stream, env=None) -> bool:
    """Whether interactive console output should be colored green.

    ``ENUMERATOR_COLOR`` wins when set (``always``/``never`` and friends),
    then ``FORCE_COLOR``, then the stream's own ``isatty()`` — so piped
    or captured output stays plain unless explicitly forced.
    """
    env = os.environ if env is None else env
    override = str(env.get("ENUMERATOR_COLOR", "")).strip().lower()
    if override in ("always", "1", "true", "yes", "force"):
        return True
    if override in ("never", "0", "false", "no"):
        return False
    if env.get("FORCE_COLOR"):
        return True
    isatty = getattr(stream, "isatty", None)
    try:
        return bool(isatty()) if callable(isatty) else False
    except Exception:
        return False


class GreenTextWriter:
    """Wrap a text stream so every emitted line is green.

    Inserts the green SGR code at each line start and a reset before
    every newline; partial-line writes keep the color active across
    calls.  ``reset()`` terminates a dangling color at session end.
    All other attributes (``encoding``, ``buffer``, ...) delegate to
    the wrapped stream.
    """

    def __init__(self, stream) -> None:
        self._stream = stream
        self._line_start = True

    def write(self, text) -> int:
        if isinstance(text, bytes):
            return self._stream.write(text)
        if not text:
            return 0
        chunks: list[str] = []
        if self._line_start:
            chunks.append(ANSI_GREEN)
            self._line_start = False
        body = text.replace("\n", ANSI_RESET + "\n" + ANSI_GREEN)
        if body.endswith(ANSI_GREEN):
            # Text ended at a newline: the reset is already emitted and
            # no green should dangle into the next write.
            body = body[: -len(ANSI_GREEN)]
            self._line_start = True
        chunks.append(body)
        self._stream.write("".join(chunks))
        return len(text)

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    def flush(self) -> None:
        flush = getattr(self._stream, "flush", None)
        if callable(flush):
            flush()

    def isatty(self) -> bool:
        isatty = getattr(self._stream, "isatty", None)
        try:
            return bool(isatty()) if callable(isatty) else False
        except Exception:
            return False

    def reset(self) -> None:
        """Terminate any dangling green so the terminal returns to normal."""
        if not self._line_start:
            self._stream.write(ANSI_RESET)
            self._line_start = True
            self.flush()

    def __getattr__(self, name: str):
        return getattr(self._stream, name)


def _root_cli() -> click.Group:
    from ..main import cli

    return cli


def _resolve_node(parts: list[str]) -> click.Command:
    """Walk the Click tree over leading group tokens (like guide._inject)."""
    node: click.Command = _root_cli()
    for token in parts:
        if isinstance(node, click.Group) and token in node.commands:
            node = node.commands[token]
        else:
            break
    return node


def completions(text: str, preceding: list[str]) -> list[str]:
    """Completion candidates for *text* after *preceding* tokens.

    Pure helper (used by the readline completer); at the first word the
    candidates are the session builtins plus every top-level CLI group,
    later words complete sub-commands of the resolved group, and a
    leading ``-`` completes that command's option flags.
    """
    if not preceding:
        pool = [*BUILTINS, *_root_cli().commands]
        return [c for c in pool if c.startswith(text)]
    node = _resolve_node(preceding)
    if text.startswith("-"):
        flags: list[str] = []
        for param in getattr(node, "params", []):
            if isinstance(param, click.Option):
                flags.extend(param.opts)
        return sorted({f for f in flags if f.startswith(text)})
    if isinstance(node, click.Group):
        return [c for c in sorted(node.commands) if c.startswith(text)]
    return []


@dataclass
class ConsoleSession:
    """One persistent console session: config + DB + context + history."""

    config_path: Path
    db_path: str
    cfg: Config
    db: Database
    program_id: int | None = None
    user_id: int | None = None
    history_file: Path | None = None
    history: list[str] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    _started: float = field(default_factory=time.monotonic, repr=False)
    _closed: bool = field(default=False, repr=False)

    def __post_init__(self) -> None:
        self.config_path = Path(self.config_path)
        if self.history_file is not None:
            self.history_file = Path(self.history_file)

    # -- prompt / status ---------------------------------------------------
    def prompt(self) -> str:
        if self.program_id is not None:
            return f"Enumerator[{self.program_id}] > "
        return PROMPT

    def status_text(self) -> str:
        lines = [
            f"{PRODUCT_NAME} {VERSION} console session",
            f"  config   : {self.config_path}",
            f"  db       : {self.db_path}",
            f"  program  : {self.program_id if self.program_id is not None else '-'}",
            f"  user     : {self.user_id if self.user_id is not None else '-'}",
            (f"  started  : {self.started_at} "
             f"({time.monotonic() - self._started:.0f}s ago)"),
            f"  history  : {len(self.history)} command(s) this session",
        ]
        try:
            lines.append(f"  schema   : v{self.db.schema_version()}")
        except Exception as exc:  # schema probe must never break status
            lines.append(f"  schema   : unavailable ({exc})")
        try:
            stats = self.db.stats()
            summary = ", ".join(
                f"{key}={value}" for key, value in sorted(stats.items()))
            lines.append(f"  db stats : {summary[:200]}")
        except Exception as exc:
            lines.append(f"  db stats : unavailable ({exc})")
        return "\n".join(lines)

    # -- context injection ---------------------------------------------------
    def inject(self, parts: list[str]) -> list[str]:
        """Append session --config/--db/--program/--user-id when accepted.

        Mirrors the guided menu: resolve the target command in the Click
        tree, then add a flag only if the command declares it and the
        user did not already pass it (``--flag value`` or ``--flag=v``).
        """
        node = _resolve_node(parts)
        flags: set[str] = set()
        for param in getattr(node, "params", []):
            if isinstance(param, click.Option):
                flags.update(param.opts)
        if not flags:
            return list(parts)

        def present(flag: str) -> bool:
            return any(a == flag or a.startswith(flag + "=") for a in parts)

        out = list(parts)
        if "--config" in flags and not present("--config"):
            out += ["--config", str(self.config_path)]
        if "--db" in flags and not present("--db"):
            out += ["--db", str(self.db_path)]
        if "--program" in flags and self.program_id is not None and not present("--program"):
            out += ["--program", str(self.program_id)]
        if "--user-id" in flags and self.user_id is not None and not present("--user-id"):
            out += ["--user-id", str(self.user_id)]
        return out

    # -- dispatch -------------------------------------------------------------
    def dispatch(self, line: str, output_func: Callable[[str], None] = print) -> bool:
        """Execute one line in the session.  Returns False to exit."""
        # shlex (posix) eats backslashes, which corrupts Windows paths
        # typed at the prompt (use db C:\data\scanner.db); forward
        # slashes are accepted by Windows APIs and by Click options.
        split_line = line.replace("\\", "/") if os.name == "nt" else line
        try:
            parts = shlex.split(split_line)
        except ValueError as exc:
            output_func(f"parse error: {exc}")
            return True
        if not parts:
            return True
        self.history.append(line.strip())
        cmd, args = parts[0].lower(), parts[1:]
        try:
            if cmd in ("exit", "quit"):
                return False
            if cmd == "help":
                output_func(HELP)
            elif cmd == "version":
                output_func(self._version_text())
            elif cmd == "status":
                output_func(self.status_text())
            elif cmd == "history":
                output_func(self._history_text(args))
            elif cmd == "clear":
                if output_func is print and sys.stdout.isatty():
                    output_func("\x1b[2J\x1b[H")
            elif cmd == "reload":
                self._reload(output_func)
            elif cmd == "use":
                self._use(args, output_func)
            elif cmd == "tasks" and not args:
                self._tasks_stats(output_func)
            elif cmd in ("guide", "menu"):
                from .guide import run_guide

                run_guide()
            elif cmd in ("reference", "commands"):
                from .reference import render

                output_func(render(tuple(args)))
            elif cmd == "console":
                output_func("error: already inside the console session; "
                            "use 'exit' to leave")
            else:
                return self._run_click(parts, output_func)
        except KeyboardInterrupt:
            output_func("^C - command interrupted; session continues")
        except Exception as exc:
            output_func(f"error: {exc}")
        return True

    def _version_text(self) -> str:
        lines = [f"{PRODUCT_NAME} {VERSION}", f"Python: {sys.version.split()[0]}"]
        lines += [f"  {key}: {value}" for key, value in describe_paths().items()]
        return "\n".join(lines)

    def _history_text(self, args: list[str]) -> str:
        try:
            limit = int(args[0]) if args else 50
        except ValueError:
            return "usage: history [n]"
        rows = self.history[:-1] if self.history and self.history[-1].startswith("history") \
            else self.history
        rows = rows[-limit:] if limit > 0 else []
        if not rows:
            return "(no commands yet)"
        start = len(self.history) - len(rows)
        return "\n".join(f"{start + i + 1:>4}  {row}" for i, row in enumerate(rows))

    def _reload(self, output_func: Callable[[str], None]) -> None:
        try:
            cfg = load_config(self.config_path)
        except Exception as exc:
            output_func(f"error: config reload failed, keeping previous: {exc}")
            return
        self.cfg = cfg
        output_func(f"config reloaded: {self.config_path}")

    def _use(self, args: list[str], output_func: Callable[[str], None]) -> None:
        if len(args) < 2:
            output_func("usage: use program|user <id|none> | use db <path> | "
                        "use config <path>")
            return
        what, value = args[0].lower(), args[1]
        if what in ("program", "user"):
            if value.lower() in ("none", "clear", "-"):
                new_value = None
            else:
                try:
                    new_value = int(value)
                except ValueError:
                    output_func(f"error: {what} id must be an integer or 'none'")
                    return
            setattr(self, "program_id" if what == "program" else "user_id", new_value)
            output_func(f"{what} context: {new_value if new_value is not None else '-'}")
        elif what == "db":
            new_db = Database(value)
            try:
                new_db.integrity_check()
            except Exception:
                new_db.close()
                raise
            self.db.close()
            self.db = new_db
            self.db_path = value
            output_func(f"database switched: {value} (schema v{new_db.schema_version()})")
        elif what == "config":
            cfg = load_config(value)  # validate before switching anything
            self.config_path = Path(value)
            self.cfg = cfg
            output_func(f"config switched: {value}")
        else:
            output_func(f"error: unknown context {what!r} "
                        "(expected program|user|db|config)")

    def _tasks_stats(self, output_func: Callable[[str], None]) -> None:
        from ..platform.infra.tasks import TaskQueue

        output_func(str(TaskQueue(self.db).stats()))

    def _run_click(self, parts: list[str], output_func: Callable[[str], None]) -> bool:
        """Pass a line through to the real Click CLI with session injection."""
        try:
            _root_cli().main(self.inject(parts), standalone_mode=False)
        except click.ClickException as exc:
            exc.show()
        except click.exceptions.Exit:
            pass
        except click.exceptions.Abort:
            output_func("^C - command aborted; session continues")
        except SystemExit:
            pass  # command chose its own exit code; the session survives
        except KeyboardInterrupt:
            output_func("^C - command interrupted; session continues")
        except Exception as exc:
            output_func(f"error: {exc}")
        return True

    # -- lifecycle -------------------------------------------------------------
    def _readline_setup(self) -> None:
        """Best-effort GNU-readline history + completion (no-op elsewhere)."""
        try:
            import readline
        except ImportError:
            return
        try:
            if self.history_file and self.history_file.is_file():
                readline.read_history_file(str(self.history_file))  # type: ignore[attr-defined]
        except Exception:
            pass

        def _complete(text: str, state: int):
            try:
                buffer = readline.get_line_buffer()  # type: ignore[attr-defined]
                begidx = readline.get_begidx()  # type: ignore[attr-defined]
            except Exception:
                buffer, begidx = text, 0
            preceding = shlex.split(buffer[:begidx]) if buffer else []
            options = completions(text, preceding)
            return options[state] if state < len(options) else None

        readline.set_completer(_complete)  # type: ignore[attr-defined]
        readline.parse_and_bind("tab: complete")  # type: ignore[attr-defined]
        try:
            readline.set_history_length(1000)  # type: ignore[attr-defined]
        except Exception:
            pass

    def close(self) -> None:
        """Persist this session's history and close the database handle."""
        if self._closed:
            return
        self._closed = True
        try:
            if self.history_file is not None:
                try:
                    self.history_file.parent.mkdir(parents=True, exist_ok=True)
                    with self.history_file.open("a", encoding="utf-8") as handle:
                        for line in self.history:
                            handle.write(line + "\n")
                except OSError:
                    pass
            # NOTE: deliberately no readline.write_history_file() here. The
            # append above is the persistence contract (self.history holds
            # every dispatched line); letting GNU readline overwrite the
            # file afterwards would truncate it whenever readline's
            # in-memory history was never populated (custom input_func,
            # or setup skipped), losing the just-appended lines on Linux.
        finally:
            self.db.close()

    def __enter__(self) -> ConsoleSession:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def loop(self, input_func: Callable[[str], str] = input,
             output_func: Callable[[str], None] = print) -> None:
        if input_func is input:
            self._readline_setup()
        output_func(f"{PRODUCT_NAME} Security Platform")
        output_func(f"version {VERSION} | config: {self.config_path} | "
                    f"db: {self.db_path} (schema v{self.db.schema_version()})")
        output_func("type 'help' for commands, 'exit' to quit; "
                    "every CLI command runs in this session.")
        try:
            while True:
                try:
                    line = input_func(self.prompt())
                except EOFError:
                    output_func("")
                    break
                except KeyboardInterrupt:
                    output_func("^C (session continues; 'exit' to quit)")
                    continue
                if not self.dispatch(line, output_func):
                    break
        finally:
            self.close()
            output_func("session closed; database saved.")


def run_console(config_path: str | Path | None = None, db_path: str | None = None,
                *, program_id: int | None = None, user_id: int | None = None,
                input_func: Callable[[str], str] = input,
                output_func: Callable[[str], None] = print,
                history_file: Path | None = None) -> ConsoleSession:
    """Open a session (load config, connect DB) and run the console loop."""
    cfg_path = Path(config_path) if config_path else default_config_path()
    cfg = load_config(cfg_path)
    resolved_db = str(db_path) if db_path else str(default_db_path())
    session = ConsoleSession(
        config_path=cfg_path,
        db_path=resolved_db,
        cfg=cfg,
        db=Database(resolved_db),
        program_id=program_id,
        user_id=user_id,
        history_file=history_file or (user_log_dir() / "console_history.txt"),
    )
    stream = sys.stdout
    if color_enabled_for(stream):
        writer = GreenTextWriter(stream)
        sys.stdout = writer
        try:
            session.loop(input_func=input_func, output_func=output_func)
        finally:
            sys.stdout = stream
            writer.reset()
    else:
        session.loop(input_func=input_func, output_func=output_func)
    return session


__all__ = [
    "ANSI_GREEN",
    "ANSI_RESET",
    "BUILTINS",
    "HELP",
    "ConsoleSession",
    "GreenTextWriter",
    "color_enabled_for",
    "completions",
    "run_console",
]
