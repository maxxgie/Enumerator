"""Tests for API key migration/reset (hardening #13)."""

from __future__ import annotations

import hashlib
import tempfile

from scanner.core.db import Database, User


def _db_with_plaintext_key() -> tuple[Database, str]:
    db = Database(tempfile.mkdtemp() + "/k.db")
    with db.session() as s:
        s.add(User(username="alice", email="a@x", role="viewer",
                   api_key="legacy-plaintext", created_at="2026-01-01"))
        s.commit()
    return db, "legacy-plaintext"


def test_migrate_hashes_plaintext() -> None:
    db, key = _db_with_plaintext_key()
    n = db.migrate_plaintext_keys()
    assert n == 1
    # idempotent: second run migrates nothing
    assert db.migrate_plaintext_keys() == 0
    # original plaintext still authenticates (looked up by hash)
    assert db.user_by_key(key) is not None
    db.close()


def test_reset_rotates_key() -> None:
    db, old = _db_with_plaintext_key()
    assert db.reset_api_key("alice", "brand-new") is True
    assert db.user_by_key(old) is None
    assert db.user_by_key("brand-new") is not None
    assert db.reset_api_key("nobody", "x") is False
    db.close()


def test_reset_stores_hash_not_plaintext() -> None:
    db, _ = _db_with_plaintext_key()
    db.reset_api_key("alice", "secret")
    with db.session() as s:
        u = s.query(User).filter_by(username="alice").one()
        assert u.api_key == hashlib.sha256(b"secret").hexdigest()
    db.close()