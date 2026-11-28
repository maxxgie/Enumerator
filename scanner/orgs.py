"""Enterprise multi-tenancy — organizations, teams, projects, memberships (ORM)."""

from __future__ import annotations

from sqlalchemy import select

from .db import Membership, Org, Project, Team, _now


class Orgs:
    def __init__(self, db):
        self.db = db

    def create_org(self, name: str) -> int:
        with self.db.session() as s:
            o = Org(name=name, created_at=_now())
            s.add(o)
            s.commit()
            return o.id

    def create_team(self, org_id: int, name: str) -> int:
        with self.db.session() as s:
            t = Team(org_id=org_id, name=name)
            s.add(t)
            s.commit()
            return t.id

    def create_project(self, org_id: int, name: str, root: str) -> int:
        with self.db.session() as s:
            p = Project(org_id=org_id, name=name, root=root, created_at=_now())
            s.add(p)
            s.commit()
            return p.id

    def add_member(self, team_id: int, username: str, permission: str = "viewer") -> int:
        with self.db.session() as s:
            m = Membership(team_id=team_id, username=username, permission=permission)
            s.add(m)
            s.commit()
            return m.id

    def projects_for_org(self, org_id: int) -> list:
        with self.db.session() as s:
            rows = s.execute(select(Project).where(Project.org_id == org_id)).scalars().all()
            return [{"id": p.id, "name": p.name, "root": p.root} for p in rows]