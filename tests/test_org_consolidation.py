"""Tests for Org/Organization model consolidation (hardening item #9)."""

from __future__ import annotations

import tempfile

from scanner.core.db import Database, Org, Organization
from scanner.core.orgs import Orgs


def test_org_is_organization_alias() -> None:
    assert Org is Organization
    assert Org.__tablename__ == "organizations"


def test_create_org_visible_via_organizations() -> None:
    db = Database(tempfile.mkdtemp() + "/org.db")
    orgs = Orgs(db)
    oid = orgs.create_org("acme")
    listed = {o["name"]: o["id"] for o in db.list_organizations()}
    assert listed.get("acme") == oid
    # teams/projects reference the consolidated organizations table
    tid = orgs.create_team(oid, "red")
    pid = orgs.create_project(oid, "proj", "example.test")
    assert isinstance(tid, int) and isinstance(pid, int)
    assert orgs.projects_for_org(oid)[0]["name"] == "proj"
    db.close()


def test_schema_version_is_32() -> None:
    from scanner.core.db import SCHEMA_VERSION
    assert SCHEMA_VERSION == "32"