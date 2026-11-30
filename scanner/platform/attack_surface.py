"""Attack Surface Intelligence Engine (spec 22) — additive facade.

Composes the existing collection, normalization, scoring, relationship, and
change primitives (``platform/intelligence.py``, ``core/db.py``) into a single
source-attributed "complete picture" for an authorized target. It never
fabricates data: sources that are unavailable simply contribute no records.

Normalization is canonical (lowercase, strip trailing dot) and dedupe is by
``(kind, asset, value, source)`` so repeated collection is idempotent.
"""

from __future__ import annotations

from urllib.parse import urlparse

_TYPES = ("domain", "subdomain", "ip", "url", "api", "cert",
          "technology", "application")


def normalize(value: str, type_: str = "subdomain") -> dict:
    """Canonical asset value + type (section 7)."""
    type_ = (type_ or "subdomain").lower()
    if type_ not in _TYPES:
        raise ValueError(f"type must be one of {list(_TYPES)}")
    v = (value or "").strip().lower()
    if type_ == "url":
        v = urlparse(v).geturl()
    else:
        v = v.rstrip(".")
    return {"value": v, "type": type_}


def dedupe(records: list[dict]) -> list[dict]:
    """Dedupe by (kind, asset, value, source), preserving first occurrence."""
    seen = set()
    out = []
    for r in records:
        key = (r.get("kind"), r.get("asset_value") or r.get("asset"),
               r.get("value"), r.get("source"))
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


class AttackSurfaceEngine:
    def __init__(self, db):
        self.db = db

    @classmethod
    def for_program(cls, db, program_id: int) -> "AttackSurfaceEngine":
        return cls(db)

    def picture(self, program_id: int, asset: str | None = None) -> dict:
        """Complete, source-attributed intelligence picture (section 15)."""
        from .intelligence import IntelStore
        store = IntelStore.for_program(self.db, program_id)
        records = dedupe(self.db.list_intel(
            program_id, asset_value=asset))
        return {
            "program_id": program_id,
            "asset": asset,
            "records": records,
            "assets": self.db.list_targets(program_id, limit=100000),
            "dns": self.db.list_dns(asset) if asset else [],
            "certs": self.db.list_certs(asset) if asset else [],
            "technologies": self.db.list_tech(asset) if asset else [],
            "relations": self.db.list_relations(program_id, limit=100000),
            "timeline": self.db.list_timeline(program_id, limit=100000),
            "scores": self.db.list_scores(program_id, limit=100000),
            "graph": store.graph(),
            "changes": store.changes(None),
        }

    def collect(self, program_id: int, target: str, do_http: bool = True,
                external: bool = False, sources: list[str] | None = None,
                queued: bool = True) -> dict:
        """Run enabled sources, then return the refreshed picture."""
        import asyncio

        from .intelligence import IntelStore
        store = IntelStore.for_program(self.db, program_id)
        opts = {"do_http": do_http, "external": external,
                "sources": sources or None}
        if queued:
            out = asyncio.run(store.collect_target_queued(target, **opts))
        else:
            out = asyncio.run(store.collect_target(target, **opts))
        return {"collected": out,
                "picture": self.picture(program_id, target)}