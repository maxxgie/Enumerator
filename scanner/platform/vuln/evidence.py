"""Centralized, tamper-evident evidence store (spec 14).

Artifacts (requests, responses, screenshots, logs, payloads, proof files) are
normalized, SHA-256 hashed, optionally encrypted at rest (Fernet, when
``SCANNER_ENCRYPTION_KEY`` is present), appended to a hash chain, linked to
findings, and exportable as a bundle with redaction applied. No public hosting;
local only.
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import re
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from ...core.audit import AuditLog
from ...core.crypto_store import encrypt_file, load_key
from ...core.db import Database

TEXT_KINDS = {"request", "response", "log", "payload", "proof", "note"}
# Serializes head-read + chain-append in-process so parallel AEK node writers
# cannot fork the evidence chain (prev hash read and append were two ops).
_CHAIN_APPEND_LOCK = threading.Lock()
_HEADER_SECRET_RE = re.compile(
    r"(?im)^([ \t]*(?:authorization|proxy-authorization|set-cookie|cookie|"
    r"x-api-key|token|secret|password|passwd|api[_-]?key)[ \t]*[:=][ \t]*)"
    r"[^\r\n]*$")
_INLINE_SECRET_RE = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|sid)\s*=\s*([^\s;,]+)")


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def redact(text: str) -> str:
    """Redact secret-looking headers and assignments from a text artifact."""
    text = _HEADER_SECRET_RE.sub(lambda m: f"{m.group(1)}<redacted>",
                                 text or "")
    return _INLINE_SECRET_RE.sub(lambda m: f"{m.group(1)}=<redacted>", text)


@dataclass
class EvidenceStore:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> EvidenceStore:
        return cls(db=db, program_id=program_id, cfg=cfg or {})

    def _conf(self, name: str, default):
        data = self.cfg or {}
        nested = data.get("evidence") if isinstance(
            data.get("evidence"), dict) else {}
        if name in nested:
            return nested[name]
        return default

    def _dir(self) -> Path:
        return Path(str(self._conf("dir", "reports/evidence"))) / str(
            self.program_id)

    def _key(self) -> bytes | None:
        try:
            return load_key()
        except Exception:
            return None

    def _audit(self) -> AuditLog:
        return AuditLog(self._conf("audit_log", "reports/audit.jsonl"))

    def _write(self, data: bytes, digest: str, ext: str) -> tuple[str, bool]:
        directory = self._dir()
        directory.mkdir(parents=True, exist_ok=True)
        final = directory / f"{digest}{ext}"
        encrypted = False
        if self._conf("encrypt", True) and self._key() is not None:
            tmp = directory / f".{digest}.tmp"
            tmp.write_bytes(data)
            encrypt_file(tmp, final)
            tmp.unlink(missing_ok=True)
            encrypted = True
        else:
            final.write_bytes(data)
        return str(final), encrypted

    def add(self, kind: str, *, data: bytes | None = None,
            path: str | None = None, tags: list | None = None,
            metadata: dict | None = None, finding_id: int | None = None,
            encrypt: bool | None = None) -> dict:
        kind = (kind or "file").lower()
        if data is None and path:
            data = Path(path).read_bytes()
        if data is None:
            raise ValueError("evidence requires data or path")
        maximum = int(self._conf("max_bytes", 104857600))
        if len(data) > maximum:
            raise ValueError(f"evidence exceeds max_bytes ({maximum})")
        digest = _sha(data)
        mime = mimetypes.guess_type(path or f"artifact{digest[:4]}")[0] or \
            "application/octet-stream"
        ext = mimetypes.guess_extension(mime) or ".bin"
        stored_path, encrypted = self._write(data, digest, ext)
        evidence_id = self.db.create_evidence(
            self.program_id, kind, stored_path, digest, len(data), mime,
            encrypted=encrypted, tags=tags, metadata=metadata)
        with _CHAIN_APPEND_LOCK:
            prev = self.db.get_chain_head()
            chain_hash = _sha(f"{evidence_id}{prev}{digest}".encode())
            self.db.append_evidence_chain(evidence_id, prev, chain_hash)
        if finding_id is not None:
            self.db.link_evidence(int(finding_id), evidence_id)
        self.db.add_history(self.program_id, "evidence_added", "cli",
                            {"evidence_id": evidence_id, "kind": kind,
                             "sha256": digest, "encrypted": encrypted})
        self._audit().write("evidence_added", program_id=self.program_id,
                            evidence_id=evidence_id, kind=kind,
                            sha256=digest, encrypted=encrypted)
        return self.db.get_evidence(evidence_id)

    def add_screenshot_png(self, data: bytes, *, url: str | None = None,
                           finding_id: int | None = None,
                           tags: list | None = None) -> dict:
        """Store raw PNG bytes as chained ``screenshot`` evidence."""
        metadata = {"source": "screenshot"}
        if url:
            metadata["url"] = url
        merged = list(dict.fromkeys([*(tags or []), "screenshot"]))
        return self.add("screenshot", data=data, path="screenshot.png",
                        tags=merged, metadata=metadata,
                        finding_id=finding_id)

    def capture_screenshot(self, url: str, *,
                           finding_id: int | None = None,
                           driver=None) -> dict:
        """Screenshot ``url`` with a browser driver and chain the PNG
        as evidence. Returns ``available: False`` with the reason
        instead of raising when no driver is usable."""
        own_driver = driver is None
        try:
            if own_driver:
                from ..ops.browser_automation import PlaywrightDriver
                driver = PlaywrightDriver()
            try:
                driver.navigate(url)
                png = driver.screenshot()
            finally:
                if own_driver:
                    driver.close()
        except Exception as exc:
            return {"available": False, "url": url, "reason": str(exc)}
        row = self.add_screenshot_png(png, url=url,
                                      finding_id=finding_id)
        return {"available": True, "url": url, "evidence": row}

    def list(self, kind: str | None = None, tag: str | None = None,
             finding_id: int | None = None) -> list[dict]:
        return self.db.list_evidence_records(
            self.program_id, kind=kind, tag=tag, finding_id=finding_id)

    def show(self, evidence_id: int) -> dict | None:
        row = self.db.get_evidence(int(evidence_id))
        if not row:
            return None
        return {**row,
                "links": self.db.list_evidence_links(int(evidence_id)),
                "chain": [c for c in self.db.list_evidence_chain()
                          if c["evidence_id"] == int(evidence_id)]}

    def _read_plaintext(self, row: dict) -> bytes:
        path = Path(row["path"])
        if not path.is_file():
            raise ValueError(f"missing evidence file: {row['path']}")
        if row.get("encrypted"):
            from ...core.crypto_store import decrypt_file
            out = Path(tempfile.mkdtemp()) / "plain.bin"
            decrypt_file(path, out)
            return out.read_bytes()
        return path.read_bytes()

    def _chain_report(self) -> dict:
        """Recompute every chain entry hash from its evidence digest.

        Each entry must satisfy ``hash == sha256(evidence_id + prev_hash
        + evidence_sha256)`` and link to the previous entry's hash.
        Tampering with a digest, an entry hash, entry order, or a
        deleted evidence row all surface as breaks. The chain itself
        is global across programs (single append-only sequence)."""
        chain = self.db.list_evidence_chain(limit=1_000_000)
        breaks = []
        prev = ""
        for entry in chain:
            row = self.db.get_evidence(entry["evidence_id"])
            expected = (_sha(f"{entry['evidence_id']}{prev}"
                             f"{row['sha256']}".encode())
                        if row else None)
            if entry["prev_hash"] != prev or expected != entry["hash"]:
                breaks.append({
                    "entry_id": entry["id"],
                    "evidence_id": entry["evidence_id"],
                    "reason": ("hash mismatch" if row
                               else "missing evidence")})
            prev = entry["hash"]
        return {"ok": not breaks, "length": len(chain), "breaks": breaks}

    def verify_chain(self) -> dict:
        """Recompute the full hash chain (see ``_chain_report``)."""
        return self._chain_report()

    def verify(self, evidence_id: int | None = None) -> dict:
        rows = ([self.db.get_evidence(int(evidence_id))]
                if evidence_id is not None else self.list())
        results = []
        for row in rows:
            if not row:
                continue
            try:
                actual = _sha(self._read_plaintext(row))
            except Exception as exc:
                results.append({"id": row["id"], "state": "error",
                                "detail": str(exc)})
                continue
            results.append({"id": row["id"],
                            "state": "ok" if actual == row["sha256"]
                            else "mismatch",
                            "expected": row["sha256"], "actual": actual})
        chain = self._chain_report()
        return {"evidence": results, "chain_ok": chain["ok"],
                "chain_length": chain["length"],
                "chain_breaks": chain["breaks"]}

    def export(self, out_dir: str) -> dict:
        out = Path(out_dir)
        files_dir = out / "files"
        files_dir.mkdir(parents=True, exist_ok=True)
        manifest = []
        for row in self.list():
            data = self._read_plaintext(row)
            ext = Path(row["path"]).suffix or ".bin"
            name = f"{row['id']}{ext}"
            (files_dir / name).write_bytes(data)
            entry = {k: row[k] for k in
                     ("id", "kind", "sha256", "size", "mime", "encrypted",
                      "tags", "created_at")}
            entry["file"] = f"files/{name}"
            if row["kind"] in TEXT_KINDS:
                redacted = redact(data.decode("utf-8", "replace"))
                rname = f"{row['id']}.redacted.txt"
                (files_dir / rname).write_text(redacted, encoding="utf-8")
                entry["redacted"] = f"files/{rname}"
            manifest.append(entry)
        ids = {e["id"] for e in manifest}
        chain = [c for c in self.db.list_evidence_chain(limit=1_000_000)
                 if c["evidence_id"] in ids]
        bundle = {"program_id": self.program_id, "generated_at": _now(),
                  "count": len(manifest), "evidence": manifest,
                  "chain": chain,
                  "chain_head": chain[-1]["hash"] if chain else ""}
        (out / "manifest.json").write_text(
            json.dumps(bundle, indent=2, default=str), encoding="utf-8")
        return {"out_dir": str(out), "count": len(manifest),
                "manifest": str(out / "manifest.json")}

    def verify_export(self, out_dir: str) -> dict:
        """Verify an exported bundle offline: recompute every file
        digest against the manifest and every chain entry hash from
        the manifest digests. Works without database access."""
        out = Path(out_dir)
        manifest_path = out / "manifest.json"
        if not manifest_path.is_file():
            return {"ok": False, "reason": "missing manifest",
                    "breaks": [{"reason": "missing manifest"}]}
        bundle = json.loads(manifest_path.read_text(encoding="utf-8"))
        breaks = []
        digests: dict[int, str] = {}
        for entry in bundle.get("evidence", []):
            target = out / entry["file"]
            if not target.is_file():
                breaks.append({"id": entry["id"],
                               "reason": "missing file"})
                continue
            digests[entry["id"]] = entry["sha256"]
            if _sha(target.read_bytes()) != entry["sha256"]:
                breaks.append({"id": entry["id"],
                               "reason": "digest mismatch"})
        prev: str | None = None
        for chain_entry in bundle.get("chain", []):
            if prev is not None and chain_entry["prev_hash"] != prev:
                breaks.append({"entry_id": chain_entry["id"],
                               "reason": "prev_hash mismatch"})
            digest = digests.get(chain_entry["evidence_id"])
            expected = (_sha(f"{chain_entry['evidence_id']}"
                             f"{chain_entry['prev_hash']}{digest}".encode())
                        if digest else None)
            if expected != chain_entry["hash"]:
                breaks.append({"entry_id": chain_entry["id"],
                               "reason": "chain hash mismatch"})
            prev = chain_entry["hash"]
        return {"ok": not breaks, "breaks": breaks,
                "count": len(bundle.get("evidence", []))}


__all__ = ["TEXT_KINDS", "EvidenceStore", "redact"]