"""Takeover validation — reproducible evidence, safe (non-destructive) PoC
generation, and content-diff over time.

This module does NOT exploit a target. It re-verifies a candidate several times
to measure stability, records a content snapshot per host, diffs against the
previous snapshot, and emits a safe proof-of-concept *instruction* (a canary TXT
record the operator may publish) instead of an actual takeover.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import cast


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class ValidationResult:
    subdomain: str
    status: str
    stable: bool
    repeats: int
    content_changed: bool
    previous_hash: str | None
    current_hash: str | None
    evidence: dict = field(default_factory=dict)
    safe_poc: dict = field(default_factory=dict)


class ContentHistory:
    """Per-host content snapshots with SHA-256 diffing (filesystem-backed)."""

    def __init__(self, root: str | Path):
        self.dir = Path(root)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, host: str) -> Path:
        safe = host.replace("/", "_").replace("\\", "_").replace("..", "__")
        return self.dir / f"{safe}.json"

    def snapshot(self, host: str, status: str, content_hash: str | None) -> dict:
        prev = None
        p = self._path(host)
        if p.exists():
            try:
                prev = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                prev = None
        record = {"host": host, "status": status, "content_hash": content_hash,
                  "ts": _now()}
        p.write_text(json.dumps(record), encoding="utf-8")
        changed = bool(prev and prev.get("content_hash") != content_hash)
        return {"changed": changed,
                "previous_hash": (prev or {}).get("content_hash"),
                "current_hash": content_hash}

    def history(self, host: str) -> dict | None:
        p = self._path(host)
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None


def safe_poc(result: dict) -> dict:
    """Return a non-destructive proof instruction (no exploitation)."""
    nonce = secrets.token_hex(16)
    host = result.get("subdomain", "")
    return {
        "type": "dns_txt_canary",
        "host": host,
        "canary_value": f"takeover-verification={nonce}",
        "instructions": [
            f"Publish TXT record for {host} with value '{nonce}'.",
            "Re-run the scanner; a confirmed match proves control without exploitation.",
            "Remove the canary record after verification.",
        ],
        "destructive": False,
        "generated_at": _now(),
    }


class Validator:
    """Re-verifies candidates and builds reproducible evidence bundles."""

    def __init__(self, history_dir: str | Path | None = None,
                 repeats: int = 2, verifier=None):
        self.repeats = max(1, repeats)
        self.verifier = verifier
        self.history = ContentHistory(history_dir) if history_dir else None

    async def run(self, results: list[dict]) -> list[ValidationResult]:
        out: list[ValidationResult] = []
        for r in results:
            status = r.get("status")
            if status not in ("vulnerable", "needs_manual_verification"):
                continue
            subdomain = r.get("subdomain")
            if not subdomain:
                continue
            statuses = [status]
            if self.verifier is not None and self.repeats > 1:
                for _ in range(self.repeats - 1):
                    try:
                        again = await self.verifier.run([{
                            "host": subdomain,
                            "cname_chain": r.get("cname_chain", []),
                            "final_target": r.get("final_target"),
                            "wildcard": False,
                        }])
                        if again:
                            statuses.append(again[0].get("status"))
                    except Exception:
                        statuses.append("error")
            stable = len(set(statuses)) == 1 and statuses[0] == status
            content_hash = r.get("content_hash")
            diff = {"changed": False, "previous_hash": None,
                    "current_hash": content_hash}
            if self.history is not None:
                diff = self.history.snapshot(subdomain, status, content_hash)
            out.append(ValidationResult(
                subdomain=subdomain, status=status, stable=stable,
                repeats=len(statuses), content_changed=bool(diff.get("changed", False)),
                previous_hash=cast("str | None", diff.get("previous_hash")),
                current_hash=cast("str | None", diff.get("current_hash")),
                evidence={
                    "http_status": r.get("http_status"),
                    "matched_service": r.get("matched_service"),
                    "final_target": r.get("final_target"),
                    "cname_chain": r.get("cname_chain"),
                    "redirect_chain": r.get("redirect_chain"),
                    "content_hash": content_hash,
                    "fp_signals": r.get("fp_signals"),
                    "tls": r.get("tls"),
                    "observed_statuses": statuses,
                },
                safe_poc=safe_poc(r),
            ))
        return out

    @staticmethod
    def digest(bundle: ValidationResult) -> str:
        body = json.dumps(bundle.evidence, sort_keys=True, ensure_ascii=False,
                          default=str)
        return hashlib.sha256(body.encode("utf-8")).hexdigest()