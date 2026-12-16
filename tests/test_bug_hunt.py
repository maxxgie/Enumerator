"""Regression tests for bugs fixed in validate.py, db.py, tls.py, workflow/engine.py.

Each test asserts the FIXED behavior (no crash, no traversal, encrypted credentials,
blocked dependencies on failure).
"""
from __future__ import annotations

import asyncio
import json
import os
from datetime import UTC, datetime
from unittest.mock import MagicMock

from sqlalchemy import text

from scanner.verify.tls import _parse_cert
from scanner.verify.validate import ContentHistory, Validator, safe_poc
from scanner.workflow.engine import ModuleSpec, WorkflowEngine


class _FakeRunner:
    def __init__(self, result=None, exc=None):
        self.result = result or {}
        self.exc = exc

    async def __call__(self, ctx):
        if self.exc:
            raise self.exc
        return self.result


def _make_workflow_engine(db, program_id=1, root="example.com"):
    db.create_program(name="test-program", platform="private", url="https://example.com")
    mods = [
        ModuleSpec(name="mod-a", description="a", dependencies=[], runner=_FakeRunner({"a": 1})),
        ModuleSpec(name="mod-b", description="b", dependencies=["mod-a"], runner=_FakeRunner({"b": 2})),
        ModuleSpec(name="mod-c", description="c", dependencies=[], runner=_FakeRunner(exc=RuntimeError("boom"))),
        ModuleSpec(name="mod-d", description="d", dependencies=["mod-c"], runner=_FakeRunner({"d": 4})),
    ]
    eng = WorkflowEngine(modules=mods, db=db, program_id=program_id, root=root)
    eng.cfg_dict = {"settings": {"execution_kernel": False}}
    eng.scope = None
    eng.audit = None
    eng.metrics = None
    eng.fpdb = None
    eng.output_dir = None
    eng.force = False
    eng.strict = False
    eng.checks = []
    return eng


# ---------------------------------------------------------------- validate.py

def test_content_history_path_traversal_blocked(tmp_path):
    """P0: ContentHistory._path contains traversal attempts within the history dir."""
    ch = ContentHistory(tmp_path / "history")
    host = "..\\..\\etc\\passwd"
    p = ch._path(host)
    resolved = os.path.normpath(str(p))
    base = os.path.normpath(str(ch.dir))
    assert resolved.startswith(base + os.sep), (
        f"Path escapes history dir: {resolved} not under {base}"
    )


def test_validator_digest_handles_non_serializable_evidence():
    """P1: Validator.digest does not raise on non-serializable evidence values."""
    vr = type("VR", (), {"evidence": {"now": datetime.now(UTC)}})()
    digest = Validator.digest(vr)
    assert isinstance(digest, str) and len(digest) == 64


def test_validator_run_skips_missing_subdomain():
    """P1: Validator.run skips results without a 'subdomain' key instead of crashing."""
    async def main():
        v = Validator(repeats=1)
        results = [{"status": "vulnerable"}]  # no 'subdomain'
        out = await v.run(results)
        assert out == []
    asyncio.run(main())


def test_safe_poc_destructive_flag_false():
    """Sanity: safe_poc always reports destructive=False."""
    poc = safe_poc({"subdomain": "example.com"})
    assert poc["destructive"] is False
    assert poc["type"] == "dns_txt_canary"


# ---------------------------------------------------------------- db.py

def test_create_auth_profile_encrypts_credentials(fresh_db):
    """P1: create_auth_profile encrypts credentials into cookies_encrypted, not plaintext scopes."""
    pid = fresh_db.create_auth_profile(
        program_id=1, name="test-profile", auth_type="oauth2",
        credentials={"client_secret": "super-secret", "token": "abc123"},
        refresh_url=None, refresh_method="POST", refresh_body=None,
        refresh_headers=None,
    )
    with fresh_db.session() as s:
        row = s.execute(
            text(
                "SELECT scopes, cookies_encrypted, storage_state_encrypted "
                "FROM auth_profiles WHERE id = :id"
            ),
            {"id": pid},
        ).fetchone()
    assert row is not None
    # scopes is now an empty JSON object, not plaintext credentials.
    assert json.loads(row[0]) == {}
    # cookies_encrypted holds the encrypted credentials (non-empty).
    assert row[1] != ""
    # Credentials are not recoverable as plaintext from scopes.
    try:
        scopes = json.loads(row[0])
        assert "client_secret" not in str(scopes)
    except (json.JSONDecodeError, TypeError):
        pass


def test_save_scan_schedule_uses_schedule_program_id(fresh_db):
    """P1: save_scan_schedule reads program_id from the schedule object."""
    sched = MagicMock()
    sched.name = "daily-scan"
    sched.schedule_id = "daily-scan"
    sched.cron_expression = "0 2 * * *"
    sched.enabled = True
    sched.program_id = 42
    fresh_db.save_scan_schedule(sched)
    with fresh_db.session() as s:
        row = s.execute(
            text("SELECT program_id FROM scan_schedules WHERE name = :n"),
            {"n": "daily-scan"},
        ).fetchone()
    assert row is not None
    assert row[0] == 42, "program_id should come from schedule, not hardcoded 1"


# ---------------------------------------------------------------- tls.py

def test_parse_cert_handles_missing_san():
    """P2: _parse_cert always includes 'san' key (defensive check)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    info = _parse_cert(der)
    assert "san" in info
    assert isinstance(info["san"], list)


# ---------------------------------------------------------------- workflow/engine.py

def test_workflow_dependency_failure_blocks_dependents(fresh_db):
    """P1: workflow blocks dependents when a dependency fails, instead of masking it."""
    eng = _make_workflow_engine(fresh_db)
    results = asyncio.run(eng.run(["mod-d"]))
    statuses = {r.module: r.status for r in results}
    # mod-c failed, so mod-d must be blocked, not completed.
    assert statuses.get("mod-d") == "blocked", (
        f"Expected mod-d blocked due to failed dependency mod-c, got {statuses}"
    )
    assert statuses.get("mod-c") == "failed"
