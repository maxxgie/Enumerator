"""Shared test fixtures.

Database creation (``create_all`` over ~170 tables) costs ~12s per test;
copying a prebuilt SQLite template costs ~0.2s. Tests that need an
isolated DB should use :func:`make_database` (plain helper, usable from
legacy ``_db()`` helpers) or the ``fresh_db`` / ``program_id`` fixtures.
"""

from __future__ import annotations

import os
import shutil
import tempfile

import pytest

from scanner.core.db import Database

_template_path: str | None = None


def template_db_path() -> str:
    """Build (once per process) and return the template SQLite path."""
    global _template_path
    if _template_path and os.path.isfile(_template_path):
        return _template_path
    directory = tempfile.mkdtemp(prefix="enumerator-db-template-")
    path = os.path.join(directory, "template.db")
    db = Database(path)
    db.close()
    _template_path = path
    return path


def make_database(dest: str | None = None) -> Database:
    """Return a Database backed by a fresh copy of the template DB."""
    if dest is None:
        dest = os.path.join(tempfile.mkdtemp(prefix="enumerator-test-"),
                            "test.db")
    src = template_db_path()
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    shutil.copyfile(src, dest)
    for suffix in ("-wal", "-shm"):
        side = src + suffix
        if os.path.isfile(side):
            shutil.copyfile(side, dest + suffix)
    return Database(dest)


@pytest.fixture(scope="session")
def db_template_path() -> str:
    return template_db_path()


@pytest.fixture()
def fresh_db(tmp_path) -> Database:
    db = make_database(str(tmp_path / "test.db"))
    yield db
    db.close()


@pytest.fixture()
def program_id(fresh_db) -> int:
    pid = fresh_db.create_program("p")
    fresh_db.add_scope_rule(pid, "allow", "domain", "example.com")
    return pid
