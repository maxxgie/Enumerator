"""Authenticated role-matrix testing.

Runs the same request under several saved identities (admin / user /
anon, from ``AuthProfile`` + ``SessionState`` rows) plus unauthenticated,
and diffs the responses with :mod:`response_analysis` to classify:

- ``authentication_missing`` — anonymous access succeeds where the
  endpoint profile says authentication is required.
- ``vertical_privilege`` — a lower-ranked identity succeeds on an
  owner-role endpoint (e.g. a plain user reaching an admin endpoint).
- ``horizontal_access`` — identity B reads owner A's resource
  (response matches the owner's baseline).

Identities are supplied in-memory by the caller (see
:func:`identities_for_program`) so the engine stays transport-injectable
and unit-testable. Every run is recorded via ``Database.record_mutation``
and, when a scan id is available, issues become candidate findings.
Request execution is the caller's responsibility to authorize: the
workflow wrapper only sends traffic when ``authorized`` is set.

Stored (second-order) flows are handled by a bounded opt-in pair API,
:meth:`run_stored_pair`: an authorized write under one identity and a
read-back under others, adjudicated by a caller-supplied unique marker
that must appear in the write spec and be absent from each reader's
pre-write baseline. Without ``authorized=True`` — or without the marker
in the write spec — the pair is skipped and nothing is sent.
Payload/context adjudication for stored injection still belongs to
``VulnResearchEngine``; the planner records stored steps as manual.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import httpx

from .response_analysis import analyze_response, diff_responses, summarize_response

__all__ = [
    "Identity",
    "RoleMatrixEngine",
    "identities_for_program",
    "role_rank",
]

ROLE_RANK = {
    "anon": 0, "anonymous": 0, "unauthenticated": 0, "guest": 0,
    "user": 1, "member": 1, "customer": 1, "viewer": 1, "basic": 1,
    "staff": 2, "support": 2, "editor": 2, "moderator": 2,
    "admin": 3, "administrator": 3,
    "owner": 4, "superadmin": 4, "super_admin": 4,
}


def role_rank(role: str) -> int:
    return ROLE_RANK.get(str(role or "").strip().lower(), 1)


@dataclass
class Identity:
    name: str
    role: str = "user"
    user_ref: str = ""
    cookies: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)

    @property
    def rank(self) -> int:
        return role_rank(self.role)


ANON = Identity(name="anon", role="anon")


def identities_for_program(db, program_id: int) -> list[Identity]:
    """Build identities from stored AuthProfiles + valid SessionStates."""
    out: list[Identity] = []
    for profile in db.list_auth_profiles(program_id):
        state = db.get_session_state(profile["id"]) or {}
        if not state.get("is_valid"):
            continue
        cookies = state.get("cookies") or {}
        headers = state.get("headers") or {}
        if not cookies and not headers:
            continue
        out.append(Identity(
            name=profile["name"], role=profile.get("role") or "user",
            user_ref=profile.get("user_ref") or "",
            cookies=dict(cookies), headers=dict(headers)))
    return out


class RoleMatrixEngine:
    def __init__(self, db=None, program_id: int = 0, cfg: dict | None = None,
                 transport=None, identities: list[Identity] | None = None,
                 scan_id: int | None = None, timeout: float = 20.0):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}
        self.transport = transport
        self.identities = identities or []
        self.scan_id = scan_id
        self.timeout = timeout

    @classmethod
    def for_program(cls, db, program_id: int, cfg: dict | None = None,
                    transport=None, identities: list[Identity] | None = None,
                    scan_id: int | None = None) -> RoleMatrixEngine:
        if identities is None:
            identities = identities_for_program(db, program_id)
        return cls(db, program_id, cfg, transport, identities, scan_id)

    # -- transport ------------------------------------------------------
    def _send(self, spec: dict, identity: Identity,
              include_body: bool = False) -> dict:
        url = spec["url"]
        method = (spec.get("method") or "GET").upper()
        headers = dict(identity.headers)
        if identity.cookies:
            headers.setdefault(
                "Cookie",
                "; ".join(f"{k}={v}" for k, v in identity.cookies.items()))
        start = time.monotonic()
        with httpx.Client(transport=self.transport, timeout=self.timeout,
                          follow_redirects=False) as client:
            resp = client.request(
                method, url, params=spec.get("params") or None,
                headers=headers or None,
                content=spec.get("body"))
        elapsed = (time.monotonic() - start) * 1000.0
        body = resp.text or ""
        analysis = analyze_response(resp.status_code,
                                    dict(resp.headers), body,
                                    timing_ms=elapsed)
        return {"identity": identity.name, "role": identity.role,
                "user_ref": identity.user_ref, "status": resp.status_code,
                "analysis": analysis, "body_length": len(body),
                "body": body if include_body else ""}

    @staticmethod
    def _succeeded(result: dict) -> bool:
        a = result["analysis"]
        if not (200 <= a["status"] < 300):
            return False
        flags = a.get("flags") or []
        # Redirect-to-login / auth challenges are not successes.
        return "auth_challenge" not in flags and "redirect" not in flags

    @staticmethod
    def _matches_owner(result: dict, owner: dict) -> bool:
        if not RoleMatrixEngine._succeeded(result):
            return False
        diff = diff_responses(owner["analysis"], result["analysis"])
        return not diff.get("behavior_changed")

    # -- core -----------------------------------------------------------
    def plan(self, specs: list[dict]) -> dict:
        """What would run, without sending anything."""
        return {"endpoints": len(specs),
                "identities": [i.name for i in self.identities],
                "runs": int(len(specs) * (len(self.identities) + 1)),
                "roles": sorted({i.role for i in self.identities})}

    def run_endpoint(self, spec: dict) -> dict:
        url = spec["url"]
        results: dict[str, dict] = {}
        ordered = [ANON, *self.identities]
        for identity in ordered:
            res = self._send(spec, identity)
            results[identity.name] = res
        anon = results["anon"]
        auth_required = bool(spec.get("auth_required"))
        issues: list[dict] = []

        def issue(kind, identity, severity, evidence):
            issues.append({"kind": kind, "url": url,
                           "identity": identity.name,
                           "role": identity.role, "severity": severity,
                           "evidence": evidence})

        if auth_required and self._succeeded(anon):
            issue("authentication_missing", ANON, "high",
                  f"Anonymous request succeeded (HTTP {anon['status']}) "
                  f"on an endpoint whose profile requires authentication.")

        owner = None
        owner_user = spec.get("owner_user") or ""
        owner_role = spec.get("owner_role") or ""
        for identity in self.identities:
            if owner_user and identity.user_ref == owner_user:
                owner = results[identity.name]
                break
        if owner is None and owner_role:
            owned = [results[i.name] for i in self.identities
                     if i.role == owner_role]
            owner = owned[0] if owned else None

        if owner is not None and self._succeeded(owner):
            owner_rank = role_rank(owner["role"])
            for identity in self.identities:
                res = results[identity.name]
                if identity.name == owner["identity"]:
                    continue
                if not self._succeeded(res):
                    continue
                if owner_user and identity.user_ref \
                        and identity.user_ref != owner_user:
                    if self._matches_owner(res, owner):
                        issue("horizontal_access", identity, "high",
                              f"Identity {identity.name!r} "
                              f"({identity.user_ref}) received the "
                              f"owner's response (HTTP {res['status']}).")
                elif owner_role and identity.rank < owner_rank:
                    if self._matches_owner(res, owner):
                        issue("vertical_privilege", identity, "high",
                              f"Role {identity.role} (rank {identity.rank}) "
                              f"received the {owner_role} response "
                              f"(HTTP {res['status']}).")

        if self.db is not None:
            for identity in ordered:
                res = results[identity.name]
                diff = diff_responses(anon["analysis"], res["analysis"])
                self.db.record_mutation(
                    self.program_id, url, "role_matrix",
                    description=f"identity={identity.name} role={identity.role}",
                    request_summary={"url": url,
                                     "method": spec.get("method", "GET")},
                    response_summary=res["analysis"],
                    diff_summary=diff,
                    behavior_changed=bool(diff.get("behavior_changed")))
        if self.db is not None and self.scan_id:
            for iss in issues:
                self.db.record_finding(
                    self.scan_id,
                    {"subdomain": spec.get("host", ""),
                     "title": f"{iss['kind'].replace('_', ' ')}: {url}",
                     "class": iss["kind"], "target": url,
                     "severity": iss["severity"],
                     "status": "needs_manual_verification",
                     "evidence": iss["evidence"] + " Response: " +
                                 summarize_response(results[iss["identity"]]["analysis"])},
                    program_id=self.program_id)
        return {"url": url, "issues": issues,
                "results": {name: {"status": r["status"], "role": r["role"],
                                   "user_ref": r["user_ref"],
                                   "summary": summarize_response(r["analysis"])}
                            for name, r in results.items()}}

    def run_matrix(self, specs: list[dict]) -> dict:
        outcomes = [self.run_endpoint(s) for s in specs]
        issues = [i for o in outcomes for i in o["issues"]]
        by_kind: dict[str, int] = {}
        for iss in issues:
            by_kind[iss["kind"]] = by_kind.get(iss["kind"], 0) + 1
        return {"tested": len(specs), "issues": issues,
                "by_kind": by_kind, "outcomes": outcomes}

    def run_stored_pair(self, write_spec: dict, read_spec: dict, *,
                        writer: Identity | None = None,
                        readers: list[Identity] | None = None,
                        marker: str = "",
                        authorized: bool = False) -> dict:
        if not authorized:
            return {"skipped": True,
                    "reason": "stored_pair_requires_authorization",
                    "tested": 0, "issues": []}
        haystack = " ".join(str(write_spec.get(k) or "")
                            for k in ("url", "params", "body"))
        if not marker or marker not in haystack:
            return {"skipped": True, "reason": "marker_not_in_write_spec",
                    "tested": 0, "issues": []}
        if writer is None:
            writer = min(self.identities, key=lambda i: i.rank) \
                if self.identities else ANON
        if readers is None:
            readers = [i for i in self.identities
                       if i.name != writer.name] or [ANON]
        pre: dict[str, bool] = {}
        for identity in readers:
            res = self._send(read_spec, identity, include_body=True)
            pre[identity.name] = marker in (res.get("body") or "")
        write_res = self._send(write_spec, writer, include_body=True)
        issues: list[dict] = []
        reads: dict[str, dict] = {}
        read_results: dict[str, dict] = {}
        for identity in readers:
            res = self._send(read_spec, identity, include_body=True)
            read_results[identity.name] = res
            seen = marker in (res.get("body") or "")
            reads[identity.name] = {
                "status": res["status"], "role": identity.role,
                "marker_visible": seen,
                "summary": summarize_response(res["analysis"])}
            if seen and not pre.get(identity.name) \
                    and identity.name != writer.name:
                issues.append({
                    "kind": "cross_identity_stored_access",
                    "url": read_spec["url"],
                    "write_url": write_spec["url"],
                    "identity": identity.name, "role": identity.role,
                    "severity": "high",
                    "evidence":
                        f"Marker written by {writer.name!r} "
                        f"({writer.role}) became visible to "
                        f"{identity.name!r} ({identity.role}) on "
                        f"read-back (HTTP {res['status']})."})
        if self.db is not None:
            sent = [(writer, write_spec, write_res, "stored_pair_write")]
            sent += [(identity, read_spec, read_results[identity.name],
                      "stored_pair_read") for identity in readers]
            for identity, spec, res, kind in sent:
                diff = diff_responses(write_res["analysis"],
                                      res["analysis"])
                self.db.record_mutation(
                    self.program_id, spec["url"], kind,
                    description=f"identity={identity.name} "
                                f"role={identity.role} marker={marker}",
                    request_summary={"url": spec["url"],
                                     "method": spec.get("method", "GET")},
                    response_summary=res["analysis"],
                    diff_summary=diff,
                    behavior_changed=bool(diff.get("behavior_changed")))
        if self.db is not None and self.scan_id:
            for iss in issues:
                self.db.record_finding(
                    self.scan_id,
                    {"subdomain": read_spec.get("host", ""),
                     "title": f"{iss['kind'].replace('_', ' ')}: "
                              f"{read_spec['url']}",
                     "class": iss["kind"], "target": read_spec["url"],
                     "severity": iss["severity"],
                     "status": "needs_manual_verification",
                     "evidence": iss["evidence"]},
                    program_id=self.program_id)
        return {"tested": 1, "issues": issues, "writer": writer.name,
                "write_status": write_res["status"], "reads": reads}

    def specs_from_profiles(self, rules: tuple = ("administration",
                                                  "authentication",
                                                  "profile", "orders",
                                                  "payments", "invoices",
                                                  "api")) -> list[dict]:
        """Endpoint specs from stored profiles (auth endpoints included)."""
        if self.db is None:
            return []
        specs = []
        for p in self.db.list_endpoint_profiles(self.program_id, limit=500):
            classes = set(p.get("classifications") or [])
            if not classes.intersection(rules) \
                    and p.get("auth_required") != "yes" \
                    and not p.get("authorization_expected"):
                continue
            specs.append({
                "url": p["url"], "method": p.get("method") or "GET",
                "auth_required": p.get("auth_required") == "yes",
                "owner_role": "admin" if "administration" in classes else "",
            })
        return specs
