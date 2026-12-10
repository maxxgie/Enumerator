"""Crawl-data archival maintenance.

Crawl rows accumulate heavy text payloads (response bodies, DOM
snapshots, captured headers) that dominate database size long after
the crawl is finished. Archival applies two retention policies to
aged crawl data, oldest first:

- **strip** — blank the heavy columns on ``crawl_urls`` older than
  ``strip_days`` while keeping the URL/status metadata;
- **purge** — delete ``crawl_params``/``crawl_forms`` children and
  then the ``crawl_urls`` rows themselves when older than
  ``purge_days``.

Both operations are dry-run by default: :meth:`CrawlArchival.plan`
reports counts without touching data, and :meth:`run` only mutates
when ``execute=True``. An optional ``program_id`` scopes maintenance
to one program's crawl jobs (via the ``crawl_jobs`` join); without
it, maintenance is instance-wide.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, or_, select, update

from ...core.db import CrawlForm, CrawlJob, CrawlParam, CrawlUrl, Database

__all__ = ["CrawlArchival"]

_HEAVY_COLUMNS = ("body", "dom_snapshot", "request_headers",
                  "response_headers")


class CrawlArchival:
    def __init__(self, db: Database, program_id: int | None = None):
        self.db = db
        self.program_id = program_id

    @classmethod
    def for_program(cls, db: Database,
                    program_id: int | None = None) -> CrawlArchival:
        return cls(db, program_id)

    @staticmethod
    def _cutoff(days: int) -> str:
        return (datetime.now(UTC) - timedelta(days=max(0, int(days)))
                ).isoformat()

    def _scoped_old_urls(self, session, cutoff: str):
        """Ids of crawl_urls older than cutoff (program-scoped)."""
        query = select(CrawlUrl.id).where(CrawlUrl.created_at < cutoff)
        if self.program_id is not None:
            query = query.join(CrawlJob, CrawlUrl.job_id == CrawlJob.id).where(
                CrawlJob.program_id == self.program_id)
        return list(session.execute(query).scalars().all())

    def _counts(self, session, strip_days: int, purge_days: int) -> dict:
        strip_cutoff = self._cutoff(strip_days)
        heavy = [CrawlUrl.body != "", CrawlUrl.dom_snapshot != "",
                 CrawlUrl.request_headers.notin_(("", "{}")),
                 CrawlUrl.response_headers.notin_(("", "{}"))]
        strip_query = (select(func.count()).select_from(CrawlUrl)
                       .where(CrawlUrl.created_at < strip_cutoff,
                              or_(*heavy)))
        if self.program_id is not None:
            strip_query = strip_query.join(
                CrawlJob, CrawlUrl.job_id == CrawlJob.id).where(
                    CrawlJob.program_id == self.program_id)
        strip_count = session.execute(strip_query).scalar() or 0
        purge_ids = self._scoped_old_urls(session, self._cutoff(purge_days))
        purge_params = purge_forms = 0
        if purge_ids:
            purge_params = session.execute(
                select(func.count()).select_from(CrawlParam)
                .where(CrawlParam.url_id.in_(purge_ids))).scalar() or 0
            purge_forms = session.execute(
                select(func.count()).select_from(CrawlForm)
                .where(CrawlForm.url_id.in_(purge_ids))).scalar() or 0
        return {"strip_rows": int(strip_count),
                "purge_urls": len(purge_ids),
                "purge_params": int(purge_params),
                "purge_forms": int(purge_forms)}

    def plan(self, strip_days: int = 30, purge_days: int = 180) -> dict:
        """Report what archival would strip/purge, without mutating."""
        with self.db.session() as session:
            counts = self._counts(session, strip_days, purge_days)
        return {"mode": "plan", "program_id": self.program_id,
                "strip_days": strip_days, "purge_days": purge_days,
                **counts}

    def run(self, strip_days: int = 30, purge_days: int = 180,
            execute: bool = False, vacuum: bool = True) -> dict:
        """Strip heavy payloads, then purge aged rows (children first).

        With ``execute=False`` this is identical to :meth:`plan`."""
        if not execute:
            return self.plan(strip_days, purge_days)
        strip_cutoff = self._cutoff(strip_days)
        purge_cutoff = self._cutoff(purge_days)
        with self.db.session() as session:
            counts = self._counts(session, strip_days, purge_days)
            purge_ids = self._scoped_old_urls(session, purge_cutoff)
            if purge_ids:
                session.execute(delete(CrawlParam).where(
                    CrawlParam.url_id.in_(purge_ids)))
                session.execute(delete(CrawlForm).where(
                    CrawlForm.url_id.in_(purge_ids)))
                session.execute(delete(CrawlUrl).where(
                    CrawlUrl.id.in_(purge_ids)))
            values = {name: ("" if name in ("body", "dom_snapshot")
                             else "{}") for name in _HEAVY_COLUMNS}
            strip_query = (update(CrawlUrl).where(
                CrawlUrl.created_at < strip_cutoff).values(**values))
            if self.program_id is not None:
                job_ids = select(CrawlJob.id).where(
                    CrawlJob.program_id == self.program_id)
                strip_query = strip_query.where(
                    CrawlUrl.job_id.in_(job_ids))
            session.execute(strip_query)
            session.commit()
        vacuumed = False
        if vacuum and counts["purge_urls"]:
            vacuumed = self._vacuum()
        return {"mode": "execute", "program_id": self.program_id,
                "strip_days": strip_days, "purge_days": purge_days,
                "vacuumed": vacuumed, **counts}

    def _vacuum(self) -> bool:
        try:
            if self.db.engine.dialect.name != "sqlite":
                return False
            with self.db.engine.begin() as conn:
                conn.exec_driver_sql("VACUUM")
            return True
        except Exception:
            return False
