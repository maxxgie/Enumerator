"""Tests for the persistent console session (scanner.cli.console).

The console wraps the existing Click CLI: these tests pin the session
behaviour — startup banner, builtins, history persistence, context
injection into passthrough commands, error survival, Ctrl+C/EOF
handling and clean shutdown — without any network use.
"""

from __future__ import annotations

import io
import shutil
import sys
from pathlib import Path

import pytest

from scanner.cli.console import (
    ANSI_GREEN,
    ANSI_RESET,
    ConsoleSession,
    GreenTextWriter,
    color_enabled_for,
    completions,
    run_console,
)
from scanner.core.config import load_config
from scanner.core.db import Database
from scanner.version import VERSION


@pytest.fixture()
def session(tmp_path):
    cfg_path = tmp_path / "cfg.yaml"
    shutil.copy("scanner/config.yaml", cfg_path)
    db_path = str(tmp_path / "console.db")
    sess = ConsoleSession(
        config_path=cfg_path,
        db_path=db_path,
        cfg=load_config(cfg_path),
        db=Database(db_path),
        history_file=tmp_path / "history.txt",
    )
    yield sess
    sess.close()


def _run_loop(lines, tmp_path, **kwargs):
    cfg_path = tmp_path / "cfg.yaml"
    if not cfg_path.exists():
        shutil.copy("scanner/config.yaml", cfg_path)
    out: list[str] = []
    prompts: list[str] = []
    iterator = iter(lines)

    def _input(prompt=""):
        prompts.append(prompt)
        return next(iterator)

    sess = run_console(
        cfg_path, str(tmp_path / "loop.db"),
        input_func=_input, output_func=out.append,
        history_file=tmp_path / "history.txt", **kwargs)
    return sess, out, prompts


class TestSessionBuiltins:
    def test_status_and_version(self, session):
        out: list[str] = []
        assert session.dispatch("status", out.append) is True
        text = out[-1]
        assert "console session" in text
        assert str(session.config_path) in text
        assert "schema" in text
        assert session.dispatch("version", out.append) is True
        assert f"Enumerator {VERSION}" in out[-1]

    def test_help_lists_builtins(self, session):
        out: list[str] = []
        session.dispatch("help", out.append)
        for word in ("status", "use program", "history", "exit"):
            assert word in out[-1]

    def test_exit_and_empty_line(self, session):
        assert session.dispatch("", print) is True
        assert session.dispatch("exit", print) is False
        assert session.dispatch("quit", print) is False
        assert session.history == ["exit", "quit"]

    def test_unknown_command_survives(self, session):
        out: list[str] = []
        assert session.dispatch("definitely-not-a-command", out.append) is True
        assert session.dispatch("status", out.append) is True
        assert "console session" in out[-1]

    def test_parse_error_survives(self, session):
        out: list[str] = []
        assert session.dispatch('status "unterminated', out.append) is True
        assert "parse error" in out[-1]

    def test_nested_console_refused(self, session):
        out: list[str] = []
        assert session.dispatch("console", out.append) is True
        assert "already inside" in out[-1]


class TestContext:
    def test_use_program_and_user(self, session):
        out: list[str] = []
        session.dispatch("use program 7", out.append)
        assert session.program_id == 7
        assert session.prompt() == "Enumerator[7] > "
        session.dispatch("use user 3", out.append)
        assert session.user_id == 3
        session.dispatch("use program none", out.append)
        assert session.program_id is None
        assert session.prompt() == "Enumerator > "
        session.dispatch("use program notanint", out.append)
        assert "must be an integer" in out[-1]
        session.dispatch("use", out.append)
        assert "usage:" in out[-1]

    def test_use_db_switches_connection(self, session, tmp_path):
        out: list[str] = []
        target = str(tmp_path / "other.db")
        old_path = session.db_path
        session.dispatch(f"use db {target}", out.append)
        assert Path(session.db_path) == Path(target) != Path(old_path)
        assert "database switched" in out[-1]
        assert session.db.stats() is not None

    def test_use_config_validates_before_switch(self, session, tmp_path):
        out: list[str] = []
        bad = tmp_path / "bad.yaml"
        bad.write_text("settings:\n  concurrency: -5\n", encoding="utf-8")
        before = session.config_path
        session.dispatch(f"use config {bad}", out.append)
        assert session.config_path == before
        assert "error" in out[-1].lower()

    def test_reload_keeps_old_config_on_error(self, session):
        out: list[str] = []
        original = session.cfg
        session.config_path.write_text(
            "settings:\n  concurrency: -5\n", encoding="utf-8")
        session.dispatch("reload", out.append)
        assert session.cfg is original
        assert "keeping previous" in out[-1]


class TestInjection:
    def test_injects_db_and_config(self, session):
        injected = session.inject(["scan", "full", "example.com"])
        assert "--db" in injected
        assert injected[injected.index("--db") + 1] == session.db_path
        assert "--config" in injected
        assert injected[injected.index("--config") + 1] == str(session.config_path)

    def test_explicit_values_win(self, session):
        injected = session.inject(["db", "stats", "--db", "explicit.db"])
        assert injected.count("--db") == 1
        assert injected[injected.index("--db") + 1] == "explicit.db"
        injected_eq = session.inject(["db", "stats", "--db=explicit.db"])
        assert [a for a in injected_eq if a.startswith("--db")] == ["--db=explicit.db"]

    def test_program_injected_only_when_context_set(self, session):
        session.program_id = 9
        injected = session.inject(["workflow", "status", "example.com"])
        assert "--program" in injected
        assert injected[injected.index("--program") + 1] == "9"
        # program list has no --program option: nothing injected.
        assert "--program" not in session.inject(["program", "list"])

    def test_passthrough_uses_session_db(self, session, capsys):
        out: list[str] = []
        assert session.dispatch("db stats", out.append) is True
        captured = capsys.readouterr().out
        assert "domains" in captured  # printed by the real db stats command


class TestHistory:
    def test_history_command(self, session):
        out: list[str] = []
        session.dispatch("status", out.append)
        session.dispatch("version", out.append)
        session.dispatch("history", out.append)
        text = out[-1]
        assert "status" in text and "version" in text
        session.dispatch("history 1", out.append)
        # Last entry shown is the previous bare `history` command itself.
        assert out[-1].strip().endswith("history")
        assert "version" not in out[-1]

    def test_history_persisted_on_close(self, session):
        session.dispatch("status", print)
        session.close()
        lines = Path(session.history_file).read_text(encoding="utf-8").splitlines()
        assert lines == ["status"]
        session.close()  # idempotent: no duplicate append
        lines = Path(session.history_file).read_text(encoding="utf-8").splitlines()
        assert lines == ["status"]


class TestLoop:
    def test_loop_banner_passthrough_and_clean_exit(self, tmp_path):
        sess, out, prompts = _run_loop(
            ["status", "no-such-command", "use program 4", "exit"], tmp_path)
        assert out[0] == "Enumerator Security Platform"
        assert any("console session" in line for line in out)
        assert sess.program_id == 4
        assert prompts[0] == "Enumerator > "
        assert prompts[3] == "Enumerator[4] > "
        assert any("session closed" in line for line in out)
        saved = (tmp_path / "history.txt").read_text(encoding="utf-8").splitlines()
        assert saved[-1] == "exit"

    def test_loop_ends_on_eof(self, tmp_path):
        cfg_path = tmp_path / "cfg.yaml"
        shutil.copy("scanner/config.yaml", cfg_path)
        lines = iter(["status"])

        def _input(prompt=""):
            try:
                return next(lines)
            except StopIteration:
                raise EOFError from None

        out: list[str] = []
        sess = run_console(cfg_path, str(tmp_path / "eof.db"),
                           input_func=_input, output_func=out.append,
                           history_file=tmp_path / "history.txt")
        assert sess.history == ["status"]
        assert any("session closed" in line for line in out)

    def test_loop_survives_keyboard_interrupt_at_prompt(self, tmp_path):
        cfg_path = tmp_path / "cfg.yaml"
        shutil.copy("scanner/config.yaml", cfg_path)
        state = {"interrupted": False}
        lines = iter(["status", "exit"])

        def _input(prompt=""):
            if not state["interrupted"]:
                state["interrupted"] = True
                raise KeyboardInterrupt
            return next(lines)

        out: list[str] = []
        sess = run_console(cfg_path, str(tmp_path / "ki.db"),
                           input_func=_input, output_func=out.append,
                           history_file=tmp_path / "history.txt")
        assert any("session continues" in line for line in out)
        assert sess.history == ["status", "exit"]


class TestCompletions:
    def test_first_word_includes_builtins_and_groups(self):
        assert "status" in completions("st", [])
        assert "scan" in completions("sc", [])
        assert completions("zzz", []) == []

    def test_second_word_completes_subcommands(self):
        assert "stats" in completions("st", ["db"])
        assert "list" in completions("li", ["program"])

    def test_flag_completion(self):
        flags = completions("--d", ["db", "stats"])
        assert "--db" in flags


class _FakeTty(io.StringIO):
    def isatty(self) -> bool:
        return True


class TestGreenOutput:
    def test_writer_colors_each_line(self):
        raw = io.StringIO()
        writer = GreenTextWriter(raw)
        writer.write("hello\n")
        writer.write("wor")
        writer.write("ld\nbye")
        assert raw.getvalue() == (
            f"{ANSI_GREEN}hello{ANSI_RESET}\n"
            f"{ANSI_GREEN}world{ANSI_RESET}\n"
            f"{ANSI_GREEN}bye"
        )

    def test_writer_reset_terminates_dangling_color(self):
        raw = io.StringIO()
        writer = GreenTextWriter(raw)
        writer.write("partial")
        writer.reset()
        writer.reset()  # idempotent at line start
        assert raw.getvalue() == f"{ANSI_GREEN}partial{ANSI_RESET}"

    def test_color_enabled_precedence(self):
        tty, pipe = _FakeTty(), io.StringIO()
        assert color_enabled_for(tty, {}) is True
        assert color_enabled_for(pipe, {}) is False
        assert color_enabled_for(pipe, {"ENUMERATOR_COLOR": "always"}) is True
        assert color_enabled_for(tty, {"ENUMERATOR_COLOR": "never"}) is False
        assert color_enabled_for(pipe, {"FORCE_COLOR": "1"}) is True

    def test_run_console_greens_tty_and_restores_stdout(self, tmp_path, monkeypatch):
        fake = _FakeTty()
        monkeypatch.setattr(sys, "stdout", fake)
        monkeypatch.setenv("ENUMERATOR_COLOR", "always")
        cfg_path = tmp_path / "cfg.yaml"
        shutil.copy("scanner/config.yaml", cfg_path)
        lines = iter(["status", "exit"])

        def _input(prompt=""):
            fake.write(prompt)
            return next(lines)

        run_console(cfg_path, str(tmp_path / "green.db"),
                    input_func=_input,
                    history_file=tmp_path / "history.txt")
        text = fake.getvalue()
        assert ANSI_GREEN in text
        assert "Enumerator > " in text
        assert "console session" in text
        assert text.rstrip().endswith(ANSI_RESET) or ANSI_RESET in text
        assert sys.stdout is fake  # writer unwrapped after the session
