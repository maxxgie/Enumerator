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
    v = urlparse(v).geturl() if type_ == "url" else v.rstrip(".")
    return {"value": v, "type": type_}


def dedupe(records: list[dict]) -> list[dict]:
    """Dedupe by (kind, asset, value, source), preserving first occurrence."""
    seen = set()
    out = []
    for r in records:
        raw_data = r.get("data")
        data = raw_data if isinstance(raw_data, dict) else {}
        value = (r.get("value") or data.get("value") or data.get("url")
                 or data.get("href"))
        key = (r.get("kind"), r.get("asset_value") or r.get("asset"),
               value, r.get("source"))
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


# Entry-point signals: (path markers, points, signal label). Higher is
# probed sooner. Purely path-shape based — no requests are made here.
_ENTRY_SIGNALS = (
    (("/admin", "/wp-admin", "/console", "/manage"), 15,
     "administrative surface"),
    (("/api", "/graphql", "/v1", "/v2", "/swagger"), 20,
     "API surface"),
    (("/login", "/signin", "/sign-in", "/register", "/signup",
      "/auth", "/reset", "/password"), 12,
     "authentication surface"),
    (("/checkout", "/pay", "/payment", "/order", "/invoice"), 10,
     "transaction surface"),
    (("/upload", "/download", "/export", "/account", "/profile"), 10,
     "account/file surface"),
)


def _entry_candidates(records: list[dict],
                      assets: list[dict] | None) -> list[dict]:
    candidates: list[dict] = []
    for r in records or []:
        raw_data = r.get("data")
        data = raw_data if isinstance(raw_data, dict) else {}
        value = (r.get("value") or r.get("url") or data.get("value")
                 or data.get("url") or data.get("href") or "")
        if isinstance(value, str) and "://" in value:
            candidates.append(
                {"value": value, "kind": r.get("kind") or "url",
                 "source": r.get("source") or "",
                 "confidence": r.get("confidence")})
    for a in assets or []:
        for key in ("value", "url", "asset_value"):
            value = a.get(key) if isinstance(a, dict) else None
            if isinstance(value, str) and "://" in value:
                candidates.append(
                    {"value": value, "kind": a.get("type") or "url",
                     "source": a.get("source") or "",
                     "confidence": a.get("confidence")})
                break
    return candidates


def rank_entry_points(records: list[dict],
                      assets: list[dict] | None = None) -> list[dict]:
    """Rank discovered URL entry points for probing order.

    Deterministic and offline: score derives from path-shape signals
    (administration/API/authentication/transaction surfaces) plus up
    to 10 points from the source record's own confidence. Duplicate
    values merge, keeping the highest score and union of signals.
    """
    merged: dict[str, dict] = {}
    for cand in _entry_candidates(records, assets):
        path = urlparse(cand["value"]).path.lower()
        score = 10
        signals: list[str] = []
        for markers, points, label in _ENTRY_SIGNALS:
            if any(m in path for m in markers):
                score += points
                signals.append(label)
        conf = cand.get("confidence")
        if isinstance(conf, (int, float)):
            score += min(10, int(conf) // 10)
        row = merged.get(cand["value"])
        if row is None:
            merged[cand["value"]] = {
                "value": cand["value"], "kind": cand["kind"],
                "source": cand["source"], "confidence": conf,
                "score": score, "signals": signals}
        else:
            row["score"] = max(row["score"], score)
            for s in signals:
                if s not in row["signals"]:
                    row["signals"].append(s)
    return sorted(merged.values(),
                  key=lambda r: (-r["score"], r["value"]))


class AttackSurfaceEngine:
    def __init__(self, db):
        self.db = db

    @classmethod
    def for_program(cls, db, program_id: int) -> AttackSurfaceEngine:
        return cls(db)

    def picture(self, program_id: int, asset: str | None = None) -> dict:
        """Complete, source-attributed intelligence picture (section 15)."""
        from ..intel.intelligence import IntelStore
        store = IntelStore.for_program(self.db, program_id)
        records = dedupe(self.db.list_intel(
            program_id, asset_value=asset))
        assets = self.db.list_targets(program_id, limit=100000)
        return {
            "program_id": program_id,
            "asset": asset,
            "records": records,
            "assets": assets,
            "dns": self.db.list_dns(asset) if asset else [],
            "certs": self.db.list_certs(asset) if asset else [],
            "technologies": self.db.list_tech(asset) if asset else [],
            "relations": self.db.list_relations(program_id, limit=100000),
            "timeline": self.db.list_timeline(program_id, limit=100000),
            "scores": self.db.list_scores(program_id, limit=100000),
            "graph": store.graph(),
            "changes": store.changes(None),
            "entry_points": rank_entry_points(records, assets),
        }

    def collect(self, program_id: int, target: str, do_http: bool = True,
                external: bool = False, sources: list[str] | None = None,
                queued: bool = True) -> dict:
        """Run enabled sources, then return the refreshed picture."""
        import asyncio

        from ..intel.intelligence import IntelStore
        store = IntelStore.for_program(self.db, program_id)
        if queued:
            out = asyncio.run(store.collect_target_queued(target, do_http=do_http,
                                                          external=external,
                                                          sources=sources or None))
        else:
            out = asyncio.run(store.collect_target(target, do_http=do_http,
                                                   external=external,
                                                   sources=sources or None))
        return {"collected": out,
                "picture": self.picture(program_id, target)}