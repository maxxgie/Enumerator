"""Research knowledge base (spec 17).

Personal security knowledge system: payloads, patterns, notes, observations,
previous findings, methods, and lessons. Supports CRUD, tagging, full-text
search (in-memory index over decrypted bodies), linking to findings/assets,
evidence attachments, and import/export bundles. Bodies are encrypted at rest
with Fernet when ``SCANNER_ENCRYPTION_KEY`` is present and ``kb.encrypt`` is
true. RBAC and audit are enforced at the API/CLI layer.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ..core.crypto_store import load_key
from ..core.db import Database

_TOKEN_RE = re.compile(r"[a-z0-9_./-]+")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _tokenize(text: str) -> set[str]:
    return {t for t in _TOKEN_RE.findall((text or "").lower()) if len(t) > 1}


@dataclass
class KBStore:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> "KBStore":
        return cls(db, program_id, cfg or {})

    def _conf(self, name: str, default):
        data = self.cfg or {}
        nested = data.get("kb") if isinstance(data.get("kb"), dict) else {}
        return nested.get(name, default)

    def _key(self):
        try:
            return load_key()
        except Exception:  # noqa: BLE001
            return None

    def _encrypt(self, body: str) -> tuple[str, bool]:
        if self._conf("encrypt", True) and self._key() is not None:
            from cryptography.fernet import Fernet
            token = Fernet(self._key()).encrypt(body.encode("utf-8")).decode()
            return token, True
        return body, False

    def _decrypt(self, row: dict) -> str:
        if not row.get("encrypted"):
            return row.get("body") or ""
        from cryptography.fernet import Fernet
        key = self._key()
        if key is None:
            return ""
        return Fernet(key).decrypt((row.get("body") or "").encode()).decode()

    def add(self, kind: str, title: str, body: str, *,
            tags: list | None = None, program_id: int | None = None,
            finding_id: int | None = None, asset_id: int | None = None,
            evidence_id: int | None = None) -> dict:
        kind = (kind or "note").lower()
        pid = program_id if program_id is not None else self.program_id
        stored, encrypted = self._encrypt(body or "")
        entry_id = self.db.create_kb_entry(kind, title, stored, pid,
                                           tags or [], encrypted)
        if finding_id is not None or asset_id is not None:
            self.db.link_kb(entry_id, finding_id=finding_id, asset_id=asset_id)
        if evidence_id is not None:
            self.db.attach_kb_evidence(entry_id, int(evidence_id))
        self.db.add_history(pid, "kb_entry_added", "cli",
                            {"entry_id": entry_id, "kind": kind})
        return self.get(entry_id)

    def get(self, entry_id: int) -> dict | None:
        row = self.db.get_kb_entry(int(entry_id))
        if not row:
            return None
        row["body"] = self._decrypt(row)
        row["links"] = self.db.list_kb_links(int(entry_id))
        row["attachments"] = self.db.list_kb_attachments(int(entry_id))
        return row

    def list(self, kind: str | None = None, tag: str | None = None,
             program_id: int | None = None) -> list[dict]:
        rows = self.db.list_kb_entries(kind=kind, program_id=program_id,
                                       tag=tag)
        for r in rows:
            r["body"] = self._decrypt(r)
        return rows

    def update(self, entry_id: int, fields: dict) -> dict | None:
        if "body" in fields and fields["body"] is not None:
            stored, encrypted = self._encrypt(fields["body"])
            fields = {**fields, "body": stored}
            self.db.update_kb_entry(entry_id, fields)
            # encrypted flag is not in the allowed update set; set directly.
            row = self.db.get_kb_entry(entry_id)
            if row and encrypted:
                from sqlalchemy import select
                from ..core.db import KBEntry
                with self.db.session() as s:
                    r = s.get(KBEntry, entry_id)
                    if r:
                        r.encrypted = True
                        s.commit()
        else:
            self.db.update_kb_entry(entry_id, fields)
        return self.get(entry_id)

    def delete(self, entry_id: int) -> bool:
        return self.db.delete_kb_entry(int(entry_id))

    def link(self, entry_id: int, finding_id: int | None = None,
             asset_id: int | None = None) -> dict:
        link_id = self.db.link_kb(entry_id, finding_id=finding_id,
                                  asset_id=asset_id)
        return {"id": link_id, "entry_id": entry_id,
                "finding_id": finding_id, "asset_id": asset_id}

    def search(self, query: str, kind: str | None = None,
               tag: str | None = None, program_id: int | None = None) -> list[dict]:
        terms = _tokenize(query)
        if not terms:
            return self.list(kind=kind, tag=tag, program_id=program_id)
        scored = []
        for row in self.list(kind=kind, tag=tag, program_id=program_id):
            hay_text = f"{row.get('title')} {row.get('body')} " \
                f"{' '.join(row.get('tags') or [])}".lower()
            overlap = sum(1 for t in terms if t in hay_text)
            if overlap:
                scored.append((overlap, row))
        scored.sort(key=lambda p: (-p[0], p[1]["id"]))
        return [r for _, r in scored]

    def export(self, out_dir: str) -> dict:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        entries = []
        for row in self.list():
            entries.append({
                "id": row["id"], "program_id": row["program_id"],
                "kind": row["kind"], "title": row["title"],
                "body": row["body"], "tags": row["tags"],
                "created_at": row["created_at"], "updated_at": row["updated_at"],
                "links": self.db.list_kb_links(row["id"]),
                "attachments": self.db.list_kb_attachments(row["id"]),
            })
        bundle = {"program_id": self.program_id, "generated_at": _now(),
                  "count": len(entries), "entries": entries}
        path = out / "kb_export.json"
        path.write_text(json.dumps(bundle, indent=2, default=str),
                        encoding="utf-8")
        return {"out_dir": str(out), "count": len(entries),
                "manifest": str(path)}

    def import_bundle(self, bundle: dict) -> int:
        count = 0
        for e in bundle.get("entries", []):
            self.add(e.get("kind") or "note", e.get("title") or "",
                     e.get("body") or "", tags=e.get("tags") or [],
                     program_id=e.get("program_id"))
            count += 1
        return count


__all__ = ["KBStore"]