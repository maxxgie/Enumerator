"""Takeover claim verification — prove actual control of a dangling resource.

A fingerprint match is only a candidate. This module turns it into proof of
control by asking the operator to register the dangling resource and publish a
canary, then verifying that canary over DNS (TXT) and/or HTTP. Only a matching
canary yields ``confirmed_control=True``.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

CLAIM_PREFIX = "takeover-claim"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Claim:
    host: str
    token: str
    service: str | None = None
    status: str = "pending"   # pending | confirmed | failed
    created: str = field(default_factory=_now)
    verified: str | None = None
    method: str | None = None


class ClaimStore:
    def __init__(self, root: str | Path):
        self.dir = Path(root)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, host: str) -> Path:
        return self.dir / f"{host.replace('/', '_')}.json"

    def save(self, claim: Claim) -> None:
        self._path(claim.host).write_text(
            json.dumps(claim.__dict__, indent=2), encoding="utf-8")

    def get(self, host: str) -> Claim | None:
        p = self._path(host)
        if not p.exists():
            return None
        try:
            return Claim(**json.loads(p.read_text(encoding="utf-8")))
        except Exception:  # noqa: BLE001
            return None

    def all(self) -> list[Claim]:
        out = []
        for p in self.dir.glob("*.json"):
            try:
                out.append(Claim(**json.loads(p.read_text(encoding="utf-8"))))
            except Exception:  # noqa: BLE001
                continue
        return out


class ClaimVerifier:
    """Verifies a claim canary over DNS TXT and HTTPS body."""

    def __init__(self, store: ClaimStore, resolver=None, transport=None):
        self.store = store
        self.resolver = resolver
        self.transport = transport

    def new_claim(self, host: str, service: str | None = None) -> Claim:
        token = secrets.token_hex(16)
        claim = Claim(host=host, token=token, service=service)
        self.store.save(claim)
        return claim

    async def _txt_match(self, host: str, token: str) -> bool:
        if self.resolver is None:
            return False
        for name in (host, f"_takeover.{host}"):
            try:
                rec = await self.resolver._query(name, "TXT")  # noqa: SLF001
            except Exception:  # noqa: BLE001
                rec = []
            for r in rec or []:
                if token in str(r):
                    return True
        return False

    async def _http_match(self, host: str, token: str) -> bool:
        url = f"https://{host}/.well-known/takeover-claim.txt"
        try:
            if self.transport is not None:
                status, body, *_ = await self.transport(url)
            else:
                import httpx
                async with httpx.AsyncClient(timeout=10.0) as c:
                    r = await c.get(url)
                    status, body = r.status_code, r.text
            return status == 200 and token in (body or "")
        except Exception:  # noqa: BLE001
            return False

    async def verify(self, host: str, token: str | None = None) -> Claim:
        claim = self.store.get(host)
        if claim is None:
            raise ValueError(f"no claim for {host}")
        if token and token != claim.token:
            claim.status = "failed"
            self.store.save(claim)
            return claim
        if await self._txt_match(host, claim.token):
            claim.status, claim.method = "confirmed", "dns_txt"
        elif await self._http_match(host, claim.token):
            claim.status, claim.method = "confirmed", "http"
        else:
            claim.status = "failed"
        claim.verified = _now()
        self.store.save(claim)
        return claim

    def instructions(self, claim: Claim) -> dict:
        from .playbooks import for_service
        pb = for_service(claim.service)
        return {
            "host": claim.host,
            "token": claim.token,
            "service": claim.service,
            "playbook": pb,
            "dns_txt": f"{claim.host} TXT \"{claim.token}\"",
            "http": f"https://{claim.host}/.well-known/takeover-claim.txt -> {claim.token}",
            "then": "python -m scanner.main claim verify --host "
                    f"{claim.host} --token {claim.token}",
        }