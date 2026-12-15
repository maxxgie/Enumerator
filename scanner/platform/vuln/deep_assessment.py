"""Deep assessment reasoning: trust boundaries and application flows.

Original offline reasoning layer built on three standard assessment
principles:

1. **Every client-supplied value crosses a trust boundary.** What matters
   is not merely that a parameter exists, but where it came from
   (visible form field, hidden field, cookie, header, URL path, opaque
   encoded blob), which server-side decision it can influence (an
   authorization check, pricing, a filesystem lookup, a query, a
   redirect, rendering), and what defence the server is expected to
   apply at that boundary (recompute, re-check ownership, sign, or
   re-validate). A value that merely *looks* server-issued (hidden
   field, cookie, encoded blob) is still client-controlled.

2. **Encoding is layered.** The same input string can be interpreted
   differently by each layer that decodes it (URL decoding, path
   normalisation, framework routing, filesystem). Inconsistency between
   layers is itself a signal worth a hypothesis.

3. **Applications are state machines.** Multi-step flows (browse ->
   cart -> checkout -> payment, register -> verify -> activate) have
   ordering constraints. When the steps are inferred from shared
   identifiers and the final step carries no observed sequence-binding
   token, "skip/reorder/replay a step" is a candidate hypothesis.

Everything here except the explicit authorized ``verify_flow`` probe is
derived offline from stored endpoint profiles
(:mod:`application_understanding`). Hypotheses map onto the existing
executors in :mod:`hypotheses` with their authorization gates unchanged.
Findings are never created here --
a boundary hypothesis only ranks where an authorized check is most
likely to pay off.
"""

from __future__ import annotations

import re
from collections import Counter
from urllib.parse import urlsplit

__all__ = [
    "DEEP_CATEGORIES",
    "DeepAssessmentEngine",
    "analyse_parameter",
    "analyse_profile",
    "annotate_parameters",
    "boundary_hypotheses",
    "flow_hypotheses",
    "infer_flows",
]

# Hypothesis categories produced by this module (stored in the shared
# hypothesis store, consumed by TestPlanner unchanged).
DEEP_CATEGORIES = (
    "client_side_control_reliance",
    "opaque_client_state",
    "canonicalization_boundary",
    "workflow_state_trust",
    "workflow_state_skip",
)

# ---------------------------------------------------------------------------
# Trust model
# ---------------------------------------------------------------------------

# Location -> (trust label, why this location is deceptive or not).
_LOCATION_TRUST = {
    "hidden": (
        "client_unverified",
        ("hidden field: rendered server-side but freely editable by the client"),
    ),
    "cookie": (
        "client_unverified",
        (
            "cookie: stored and returned by the client, so its "
            "integrity is client-chosen unless signed"
        ),
    ),
    "header": ("client_unverified", "header: fully client-chosen on every request"),
    "referer": ("client_unverified", "Referer: client-chosen and routinely spoofed"),
    "query": ("client", "query parameter: client-chosen by definition"),
    "path": (
        "client",
        ("URL path segment: client-chosen, and often treated as trusted routing/Object identity"),
    ),
    "form": ("client", "form field: client-submitted"),
    "body": ("client", "request body field: client-submitted"),
    "json": ("client", "JSON body field: client-submitted"),
    "api": ("client", "API parameter: client-submitted"),
    "fragment": ("client", ("URL fragment: client-side only unless explicitly sent")),
    "websocket": ("client", "websocket message field: client-submitted"),
}

# Parameter kind -> (sink, expected server-side defence, base risk points).
_KIND_SINKS: dict[str, tuple[str, str, int]] = {
    "role": (
        "authorization_decision",
        (
            "never trust a client-sent role; derive privilege from the "
            "authenticated session server-side"
        ),
        30,
    ),
    "permission": (
        "authorization_decision",
        ("enforce permissions server-side from session state, not from a client-sent selector"),
        30,
    ),
    "identifier": (
        "authorization_object",
        (
            "after loading the object, verify the caller owns or "
            "may access it (every time, not just in the UI)"
        ),
        25,
    ),
    "object_reference": (
        "authorization_object",
        (
            "verify ownership/access on the loaded object "
            "server-side; unguessable ids are not a control"
        ),
        25,
    ),
    "username": (
        "identity_binding",
        (
            "bind the authenticated identity server-side; compare "
            "canonical forms, not raw client strings"
        ),
        18,
    ),
    "email": (
        "identity_binding",
        ("verify control of the address before trusting it for account binding or recovery"),
        18,
    ),
    "price": (
        "business_state",
        (
            "recompute price server-side from its own catalogue; a "
            "client-sent amount is a hint at most"
        ),
        28,
    ),
    "amount": (
        "business_state",
        (
            "recompute totals server-side and reject out-of-range "
            "values (negative, fractional, overflow)"
        ),
        25,
    ),
    "boolean_flag": (
        "authorization_decision",
        ("privilege/feature flags must be set by server logic, never accepted from the client"),
        28,
    ),
    "path": (
        "filesystem_locator",
        (
            "canonicalise then confine to the intended directory; "
            "reject separators and parent references after decoding"
        ),
        24,
    ),
    "filename": (
        "filesystem_locator",
        (
            "store under a server-generated name in a confined "
            "location; never seek by client-supplied name"
        ),
        22,
    ),
    "redirect": (
        "redirect_destination",
        (
            "allow-list destinations (relative paths or known "
            "hosts) instead of echoing the supplied target"
        ),
        16,
    ),
    "search_value": (
        "data_store_or_rendering",
        (
            "parameterise queries and encode on output for the "
            "exact context (HTML, attribute, script, URL)"
        ),
        16,
    ),
    "filter": (
        "data_store_or_rendering",
        (
            "allow-list filter fields/operators and parameterise "
            "values; never interpolate field names"
        ),
        16,
    ),
    "sort": (
        "data_store_or_rendering",
        (
            "allow-list sortable columns/directions; a sort key is "
            "often interpolated where values are parameterised"
        ),
        18,
    ),
    "auth_token": (
        "session_establishment",
        (
            "tokens must be opaque, random, bound to the session "
            "lifecycle and rotated on privilege change"
        ),
        20,
    ),
    "csrf_token": (
        "request_forgery_defence",
        (
            "token must be unpredictable, session-bound, "
            "single-purpose and checked on every state change"
        ),
        10,
    ),
}

# Classes implying a profile-level sink even with no suspicious parameter.
_CLASS_SINKS: dict[str, tuple[str, str, int]] = {
    "file_upload": (
        "file_storage",
        ("validate content (not just extension/MIME), store outside the web root or serve inertly"),
        24,
    ),
    "authentication": (
        "session_establishment",
        (
            "throttle/lock out, resist enumeration, and bind "
            "the new session to this authentication event"
        ),
        18,
    ),
    "password_reset": (
        "credential_recovery",
        (
            "single-use, expiring, high-entropy tokens bound "
            "to the account, independent of requested host"
        ),
        24,
    ),
    "graphql": (
        "schema_field_authorization",
        (
            "authorise per field/object, not only at the endpoint; "
            "treat introspection as schema disclosure"
        ),
        16,
    ),
    "websocket": (
        "realtime_channel",
        ("authenticate the handshake and authorise every message channel, not just the connection"),
        16,
    ),
}

_OPAQUE_NAME_RE = re.compile(
    r"viewstate|__state|serialized|serialised|blob|payload|opaque|"
    r"clientdata|client_data|savedstate|saved_state|formstate|"
    r"form_state|sessiondata|session_data",
    re.IGNORECASE,
)
_STATE_NAME_RE = re.compile(
    r"(^|_)(status|state|step|phase|stage|workflow|flow_state|"
    r"order_status)(_|$)|^is_(paid|completed|verified|approved)",
    re.IGNORECASE,
)
_ENCODED_VALUE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{40,}$")
_ENCODED_SEP_RE = re.compile(r"%2f|%5c|%252f|%255c|\.\.|/\.|/\.\.?/", re.IGNORECASE)

# Locations whose values arrive dressed as server-issued state.
_UNVERIFIED_LOCATIONS = {"hidden", "cookie", "header", "referer"}

_FINAL_SEGMENTS = {
    "pay",
    "payment",
    "payments",
    "checkout",
    "confirm",
    "complete",
    "finish",
    "placeorder",
    "place",
    "submit",
    "finalize",
    "finalise",
    "purchase",
    "buy",
}
_EARLY_CLASSES = {
    "authentication": 0,
    "registration": 0,
    "session": 0,
    "search": 1,
    "api": 1,
    "web_page": 1,
    "documentation": 1,
    "profile": 2,
    "checkout": 2,
    "orders": 2,
    "invoices": 2,
    "messaging": 2,
    "payments": 3,
}


def _hyp(
    category: str,
    statement: str,
    rationale: str,
    suggested_validation: str,
    priority: int,
    signals: list[str],
) -> dict:
    return {
        "category": category,
        "statement": statement,
        "rationale": rationale,
        "suggested_validation": suggested_validation,
        "priority": max(0, min(100, priority)),
        "signals": signals,
    }


def _param_location(param: dict) -> str:
    loc = str(param.get("location") or "query").lower()
    itype = str(param.get("input_type") or param.get("type") or "").lower()
    if loc == "form" and itype == "hidden":
        return "hidden"
    return loc


def analyse_parameter(param: dict, classes: set[str] | None = None) -> dict:
    """One parameter's trust boundary: source trust, sink, expected defence."""
    name = str(param.get("name") or "")
    kind = str(param.get("kind") or "other")
    location = _param_location(param)
    trust, trust_why = _LOCATION_TRUST.get(
        location, ("client", "parameter value supplied by the client")
    )
    if kind == "csrf_token":
        trust = "session_bound_expected"
        trust_why = (
            "anti-forgery token: only trustworthy when the server issued it bound to this session"
        )
    sink, defence, points = _KIND_SINKS.get(
        kind,
        ("unknown_sink", ("no defence inferable offline; treat as unvalidated client input"), 8),
    )
    signals: list[str] = [f"{name} ({kind}) via {location}: {trust_why}"]
    risk = points
    if location in _UNVERIFIED_LOCATIONS:
        risk += 10
        signals.append(
            f"{name} arrives via {location} -- a channel operators "
            "mistake for server state, but the client controls it fully"
        )
    if kind in {"role", "permission", "price", "amount"}:
        risk += 6
        signals.append(
            f"{name} directly selects {sink.replace('_', ' ')}: the "
            "client value, if trusted, *is* the decision"
        )
    if kind == "boolean_flag" and (
        param.get("sensitivity") == "high"
        or re.search(
            r"admin|staff|author|privilege|"
            r"elevat|superuser|root",
            name,
            re.IGNORECASE,
        )
    ):
        sink = "authorization_decision"
        signals.append(f"{name} is a privilege-shaped boolean flag")
    if location == "path" and kind in {"identifier", "object_reference"}:
        risk += 5
        signals.append(
            f"{name} is addressed in the URL path, so object "
            "identifiers are enumerable by construction"
        )
    value = str(param.get("value_sample") or "")
    if _OPAQUE_NAME_RE.search(name) or (
        _ENCODED_VALUE_RE.match(value or "")
        and sink
        in {
            "authorization_decision",
            "business_state",
            "authorization_object",
            "session_establishment",
        }
    ):
        signals.append(
            f"{name} looks like opaque/encoded client state: "
            "its integrity depends entirely on a server-side "
            "signature or encryption check"
        )
    return {
        "parameter": name,
        "kind": kind,
        "location": location,
        "source_trust": trust,
        "sink": sink,
        "expected_defence": defence,
        "risk_points": risk,
        "signals": signals,
    }


def analyse_profile(profile: dict) -> dict:
    """Trust boundaries for one endpoint profile (parameters + profile sinks)."""
    classes = set(profile.get("classifications") or [])
    boundaries = [
        analyse_parameter(p, classes)
        for p in profile.get("params") or []
        if isinstance(p, dict) and p.get("name")
    ]
    profile_boundaries: list[dict] = []
    for cls in sorted(classes & _CLASS_SINKS.keys()):
        sink, defence, points = _CLASS_SINKS[cls]
        profile_boundaries.append(
            {
                "parameter": "",
                "kind": cls,
                "location": "endpoint",
                "source_trust": "client",
                "sink": sink,
                "expected_defence": defence,
                "risk_points": points,
                "signals": [
                    (f"endpoint classified {cls}: requests cross into {sink.replace('_', ' ')}")
                ],
            }
        )
    all_b = boundaries + profile_boundaries
    return {
        "url": profile.get("url") or "",
        "method": (profile.get("method") or "GET").upper(),
        "classifications": sorted(classes),
        "boundaries": boundaries,
        "profile_boundaries": profile_boundaries,
        "max_risk_points": max((b["risk_points"] for b in all_b), default=0),
        "by_sink": dict(Counter(b["sink"] for b in all_b)),
    }


def annotate_parameters(params: list[dict], classes: list[str] | None = None) -> list[dict]:
    """Copy understood parameters with their trust boundary attached.

    The annotation rides inside the profile's persisted ``params`` JSON,
    so stored profiles gain boundary reasoning without a schema change.
    """
    cls_set = set(classes or [])
    out: list[dict] = []
    for param in params or []:
        if not isinstance(param, dict):
            out.append(param)
            continue
        boundary = analyse_parameter(param, cls_set)
        out.append(
            {
                **param,
                "trust_boundary": {
                    "source_trust": boundary["source_trust"],
                    "sink": boundary["sink"],
                    "expected_defence": boundary["expected_defence"],
                    "risk_points": boundary["risk_points"],
                    "signals": boundary["signals"],
                },
            }
        )
    return out


def boundary_hypotheses(profile: dict) -> list[dict]:
    """Hypotheses derived from an endpoint's trust boundaries.

    Shape-compatible with :func:`hypotheses.generate_hypotheses` output
    so the existing planner/executors consume them unchanged.
    """
    analysis = analyse_profile(profile)
    params = [p for p in profile.get("params") or [] if isinstance(p, dict)]
    by_name = {str(p.get("name") or ""): p for p in params}
    profile.get("url") or ""
    method = (profile.get("method") or "GET").upper()
    out: list[dict] = []

    def names(rows: list[dict]) -> str:
        return ", ".join(str(r.get("parameter") or "?") for r in rows[:4])

    # 1. Client-side control reliance: a security decision value arrives
    #    through a channel dressed as server state (hidden/cookie/header).
    reliance = [
        b
        for b in analysis["boundaries"]
        if b["source_trust"] == "client_unverified"
        and b["risk_points"] >= 30
        and b["sink"]
        in {"authorization_decision", "business_state", "authorization_object", "identity_binding"}
    ]
    if reliance:
        top = max(b["risk_points"] for b in reliance)
        out.append(
            _hyp(
                "client_side_control_reliance",
                f"Security-relevant value(s) ({names(reliance)}) travel via "
                "a client-controlled channel that looks server-issued",
                "; ".join(s for b in reliance for s in b["signals"][:1]),
                "Tamper the value(s) on a canary account and read back the "
                "effective server-side state (BusinessLogicEngine scenarios, "
                "authorized only); a persisted changed decision confirms. "
                "Never tamper another user's objects.",
                min(88, 55 + top // 2),
                [f"boundary {b['parameter']}->{b['sink']} via {b['location']}" for b in reliance],
            )
        )

    # 2. Opaque client state whose integrity is unverified offline.
    opaque = [b for b in analysis["boundaries"] if any("opaque/encoded" in s for s in b["signals"])]
    if opaque:
        out.append(
            _hyp(
                "opaque_client_state",
                f"Opaque client-carried state ({names(opaque)}) may lack integrity protection",
                "; ".join(s for b in opaque for s in b["signals"]),
                "Offline: decode the structure and check for embedded "
                "decision fields (ids, amounts, roles, flags). Authorized "
                "validation: flip one embedded field on a canary object and "
                "read back; acceptance without a signature error confirms "
                "the reliance.",
                76,
                [f"opaque state parameter: {b['parameter']}" for b in opaque],
            )
        )

    # 3. Canonicalisation boundary: layered decoding of path/file targets.
    canon: list[dict] = []
    for b in analysis["boundaries"]:
        param = by_name.get(b["parameter"]) or {}
        value = str(param.get("value_sample") or "")
        if b["kind"] in {"path", "filename", "redirect"} and (
            b["location"] == "path"
            or _ENCODED_SEP_RE.search(value)
            or _ENCODED_SEP_RE.search(b["parameter"])
        ):
            canon.append(b)
    if canon:
        out.append(
            _hyp(
                "canonicalization_boundary",
                f"Path-like input ({names(canon)}) is interpreted through "
                "several decoding layers, which may disagree",
                "Canonicalisation hazards arise when routing, framework and "
                "filesystem layers decode percent-encoded separators or dot "
                "segments differently, so a validated string can become a "
                "different path downstream.",
                "Safe differential probes (VulnResearchEngine traversal/"
                "redirect classes, existing negative controls); a candidate "
                "needs content-level proof, not reflection alone.",
                70,
                [f"path-like parameter at {b['location']}: {b['parameter']}" for b in canon],
            )
        )

    # 4. Workflow-state parameter: client-settable phase/status values.
    state_params = [
        b
        for b in analysis["boundaries"]
        if _STATE_NAME_RE.search(b["parameter"]) and b["kind"] not in {"csrf_token", "auth_token"}
    ]
    if state_params and method in {"POST", "PUT", "PATCH", "DELETE"}:
        out.append(
            _hyp(
                "workflow_state_trust",
                f"Workflow state value(s) ({names(state_params)}) appear "
                "client-settable on a state-changing endpoint",
                "Phase/status fields accepted from the client let the caller "
                "choose which workflow stage the server believes it is in "
                "(skip payment, self-approve, resubmit a completed step).",
                "Replay the terminal step with the favourable state value "
                "from a canary account and read back persisted state "
                "(BusinessLogicEngine, authorized only).",
                74,
                [f"state parameter: {b['parameter']} via {b['location']}" for b in state_params],
            )
        )

    out.sort(key=lambda h: -h["priority"])
    return out


# ---------------------------------------------------------------------------
# Application flow inference
# ---------------------------------------------------------------------------


def _segments(url: str) -> list[str]:
    path = urlsplit(url).path if "://" in (url or "") else (url or "")
    return [s.lower() for s in re.split(r"[^A-Za-z0-9]+", path) if s]


def _stage_rank(profile: dict) -> int:
    classes = set(profile.get("classifications") or [])
    segs = set(_segments(profile.get("url") or ""))
    if segs & _FINAL_SEGMENTS or classes & {"payments", "checkout"}:
        # A checkout *page* is mid-flow; a pay-shaped final segment or a
        # payments classification is terminal.
        if classes & {"payments"} or segs & _FINAL_SEGMENTS:
            return 3
        return 2
    ranks = [_EARLY_CLASSES.get(c, 1) for c in classes]
    return min(ranks) if ranks else 1


def _is_finalize(profile: dict) -> bool:
    segs = _segments(profile.get("url") or "")
    classes = set(profile.get("classifications") or [])
    if segs and segs[-1] in _FINAL_SEGMENTS:
        return True
    return "payments" in classes and bool(
        set(segs) & (_FINAL_SEGMENTS | {"order", "orders", "charge", "transaction"})
    )


def infer_flows(profiles: list[dict]) -> list[dict]:
    """Infer candidate multi-step flows from shared identifiers.

    A flow is *inferred*, never observed order: endpoints on one host are
    linked when they share a parameter name or a leading path segment
    with a terminal (pay/confirm/finish-shaped) endpoint. The evidence
    strings make the inference auditable; sequence-binding tokens on the
    terminal step lower confidence instead of being ignored.
    """
    by_host: dict[str, list[dict]] = {}
    for profile in profiles or []:
        host = urlsplit(profile.get("url") or "").hostname or ""
        if host:
            by_host.setdefault(host, []).append(profile)

    flows: list[dict] = []
    for host, rows in sorted(by_host.items()):
        finals = [p for p in rows if _is_finalize(p)]
        for final in finals:
            final_params = {
                str(p.get("name") or "").lower()
                for p in final.get("params") or []
                if isinstance(p, dict) and p.get("name")
            }
            final_segs = _segments(final.get("url") or "")
            prefix = final_segs[0] if len(final_segs) > 1 else ""
            steps: list[dict] = []
            for row in rows:
                if row is final:
                    continue
                row_params = {
                    str(p.get("name") or "").lower()
                    for p in row.get("params") or []
                    if isinstance(p, dict) and p.get("name")
                }
                shared = sorted(final_params & row_params)
                row_segs = _segments(row.get("url") or "")
                same_prefix = bool(prefix and row_segs and row_segs[0] == prefix)
                if not shared and not same_prefix:
                    continue
                evidence: list[str] = []
                if shared:
                    evidence.append(f"shared parameter(s): {', '.join(shared[:4])}")
                if same_prefix:
                    evidence.append(f"shared path prefix: /{prefix}/")
                steps.append(
                    {
                        "url": row.get("url") or "",
                        "classifications": row.get("classifications") or [],
                        "stage_rank": _stage_rank(row),
                        "evidence": evidence,
                    }
                )
            if not steps:
                continue
            steps.sort(key=lambda s: (s["stage_rank"], s["url"]))
            has_binding = any(
                (p.get("kind") == "csrf_token") or _STATE_NAME_RE.search(str(p.get("name") or ""))
                for p in final.get("params") or []
                if isinstance(p, dict)
            )
            flows.append(
                {
                    "host": host,
                    "finalize_url": final.get("url") or "",
                    "steps": [s["url"] for s in steps] + [final.get("url") or ""],
                    "step_detail": steps,
                    "shared_evidence": sorted({e for s in steps for e in s["evidence"]}),
                    "sequence_binding_observed": bool(has_binding),
                    "inference": "inferred_from_shared_identifiers",
                    "verification": {
                        "status": "inferred_only",
                        "basis": "shared_identifiers_and_path_structure",
                        "observed_order": False,
                        "required_probe": (
                            "From a canary account, invoke the terminal step "
                            "directly without the preceding steps and read "
                            "back persisted state (BusinessLogicEngine "
                            "scenario, authorized only)"
                        ),
                        "sequence_binding_observed": bool(has_binding),
                    },
                }
            )
    flows.sort(key=lambda f: (f["host"], f["finalize_url"]))
    return flows


def flow_hypotheses(profiles: list[dict]) -> list[dict]:
    """Workflow-skip hypotheses for inferred flows (one per terminal step)."""
    out: list[dict] = []
    for flow in infer_flows(profiles):
        steps = flow["steps"]
        if len(steps) < 2:
            continue
        shared = flow["shared_evidence"]
        priority = 62 + 3 * min(4, len(steps)) + 4 * min(3, len(shared))
        if flow["sequence_binding_observed"]:
            priority -= 12
        priority = max(50, min(84, priority))
        out.append(
            _hyp(
                "workflow_state_skip",
                "Terminal workflow step may be reachable without completing "
                f"the inferred preceding steps ({' -> '.join(steps)})",
                "Inferred multi-step flow on this host; evidence: "
                + ("; ".join(shared) or "shared host/path structure")
                + ". No observed ordering was recorded -- the sequence is "
                "inferred, so the hypothesis asks whether the server "
                "enforces prerequisites, not whether the flow exists."
                + (
                    " A sequence-binding token was observed on the terminal "
                    "step, which lowers (not removes) the priority."
                    if flow["sequence_binding_observed"]
                    else " No sequence-binding token was observed on the terminal step."
                ),
                "From a canary account, invoke the terminal step directly "
                "without the preceding steps and read back persisted state "
                "(BusinessLogicEngine scenario, authorized only).",
                priority,
                [f"inferred step: {s}" for s in steps]
                + [f"evidence: {e}" for e in shared]
                + ["verification: inferred_only (no observed ordering recorded)"],
            )
        )
        out[-1]["url"] = flow["finalize_url"]
        out[-1]["flow"] = flow
        out[-1]["verification"] = flow["verification"]
    out.sort(key=lambda h: -h["priority"])
    return out


# ---------------------------------------------------------------------------
# DB-backed runner (workflow module + ResearchAssistant integration point)
# ---------------------------------------------------------------------------


class DeepAssessmentEngine:
    """Persist boundary/flow hypotheses and boundary decisions to the DB.

    Reuses the existing hypothesis store (idempotent upsert by
    url+category) and the reasoning-decision ledger. The reasoning
    paths (``run``/``summary``) send no requests; only the explicit,
    authorized ``verify_flow`` probe executes through
    BusinessLogicEngine.
    """

    def __init__(self, db, program_id: int, cfg: dict | None = None,
                 transport=None):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}
        # Optional injected transport, forwarded only to the authorized
        # flow-verification probe (BusinessLogicEngine). The offline
        # reasoning paths never send requests.
        self.transport = transport

    @classmethod
    def for_program(cls, db, program_id: int, cfg: dict | None = None,
                    transport=None) -> DeepAssessmentEngine:
        return cls(db, program_id, cfg, transport=transport)

    # -- chunked profile access ------------------------------------------
    #
    # Profiles are fetched in fixed-size offset pages so a large program
    # is never loaded with one giant query, and ``limit=None``/``0`` means
    # "all profiles" instead of silently truncating at a hard cap.
    # ``run()`` still materialises the scanned profiles afterwards for
    # flow inference; the chunking bounds each DB round-trip.

    def _iter_profiles(self, limit: int | None = None,
                       chunk_size: int = 500):
        """Yield stored endpoint profiles in ``chunk_size`` pages.

        ``limit`` caps the total yielded (``None``/``0`` = all). Falls
        back to a single ``list_endpoint_profiles(limit=...)`` call for
        DB-like objects without offset support.
        """
        want = int(limit) if limit else None
        yielded = 0
        offset = 0
        while True:
            take = chunk_size
            if want is not None:
                take = min(chunk_size, want - yielded)
                if take <= 0:
                    break
            try:
                chunk = self.db.list_endpoint_profiles(
                    self.program_id, limit=take, offset=offset)
            except TypeError:
                # Older DB-like objects without offset paging.
                chunk = self.db.list_endpoint_profiles(
                    self.program_id,
                    limit=(want if want is not None else take))
                yield from chunk
                return
            if not chunk:
                break
            yield from chunk
            yielded += len(chunk)
            offset += len(chunk)
            if len(chunk) < take:
                break

    def _all_profiles(self, limit: int | None = None) -> list[dict]:
        return list(self._iter_profiles(limit=limit))

    def _profiles_total(self, scanned: int) -> int:
        counter = getattr(self.db, "count_endpoint_profiles", None)
        if callable(counter):
            try:
                return int(counter(self.program_id))
            except Exception:
                return scanned
        return scanned

    def _record_decision_once(self, profile: dict, analysis: dict) -> bool:
        subject = f"endpoint:{analysis['url']}"
        decision = (
            f"boundaries={len(analysis['boundaries'])} max_risk={analysis['max_risk_points']}"
        )
        try:
            existing = self.db.list_reasoning_decisions(
                self.program_id,
                kind="boundary_analysis",
                subject_kind="endpoint",
                subject_ref=subject,
                limit=20,
            )
        except Exception:
            existing = []
        if any(r.get("decision") == decision for r in existing):
            return False
        signals = [s for b in analysis["boundaries"][:3] for s in b["signals"][:1]]
        try:
            self.db.record_reasoning_decision(
                self.program_id,
                "boundary_analysis",
                "endpoint",
                subject,
                decision,
                confidence=min(90, 40 + analysis["max_risk_points"]),
                rationale="; ".join(signals) or "no boundary signals",
                evidence_refs=[subject],
                alternatives=[],
            )
        except Exception:
            return False
        return True

    def _requeue_candidates(self, rows: list[dict]) -> list[dict]:
        """Profile-driven crawl re-queue candidates.

        Classification-aware crawl priority only has meaning once an
        endpoint is profiled, and profiles only exist after research.
        This is the production caller: sensitive-classified or
        high-boundary-risk endpoints are queued for re-crawl with
        ``priority_for(..., classifications=...)`` applied.
        """
        try:
            from ..crawl.priority import _CLASS_ADJUSTMENTS, priority_for
        except Exception:
            return []
        out: list[dict] = []
        for row in rows:
            classes = [str(c) for c in row.get("classifications") or []]
            if not (set(classes) & set(_CLASS_ADJUSTMENTS)) and row.get("max_risk_points", 0) < 40:
                continue
            url = row.get("url") or ""
            if not url:
                continue
            score = priority_for(url, 0, bool(row.get("has_params")),
                                 classifications=[str(c).lower() for c in classes])
            out.append({"url": url, "method": row.get("method") or "GET",
                        "crawl_priority": score,
                        "classifications": classes,
                        "max_risk_points": row.get("max_risk_points", 0)})
        out.sort(key=lambda r: (r["crawl_priority"], -r["max_risk_points"], r["url"]))
        return out

    def _enqueue_requeue(self, candidates: list[dict]) -> int:
        """Enqueue deduped re-crawl tasks (task priority inverted: the
        claim order is priority-descending, crawl priority ascending)."""
        queued_urls: set[str] = set()
        try:
            import json as _json

            for t in self.db.list_tasks(limit=5000, status="queued"):
                if t.get("name") != "crawl_url":
                    continue
                payload = t.get("payload") or {}
                if isinstance(payload, str):
                    try:
                        payload = _json.loads(payload or "{}")
                    except Exception:
                        payload = {}
                if isinstance(payload, dict) and payload.get("url"):
                    queued_urls.add(str(payload["url"]))
        except Exception:
            queued_urls = set()
        cap = int(self.cfg.get("deep_requeue_limit") or 200)
        enqueued = 0
        for cand in candidates:
            if enqueued >= cap:
                break
            if cand["url"] in queued_urls:
                continue
            try:
                self.db.enqueue_task(
                    "crawl_url",
                    {"url": cand["url"], "method": cand["method"],
                     "crawl_priority": cand["crawl_priority"],
                     "classifications": cand["classifications"],
                     "reason": "deep_assessment classification-aware requeue",
                     "program_id": self.program_id},
                    queue="crawler",
                    priority=max(1, 100 - int(cand["crawl_priority"])),
                )
                enqueued += 1
                queued_urls.add(cand["url"])
            except Exception:
                continue
        return enqueued

    # -- observed flow verification (authorized probe only) --------------
    #
    # ``infer_flows`` only guesses ordering from shared identifiers and
    # path structure. This probe turns a guess into an observation: it
    # replays the full inferred sequence through BusinessLogicEngine,
    # then invokes the terminal step alone, and compares the two
    # terminal (or optional read-back) responses with the shared
    # ResponseNormalizer. State-changing terminals require the explicit
    # ``authorized=True`` opt-in that BusinessLogicEngine already
    # enforces; without it nothing is sent and the flow stays
    # ``inferred_only``.

    async def verify_flow(self, flow: dict, authorized: bool = False,
                          identity: str | None = None,
                          readback_step: dict | None = None) -> dict:
        """Differentially probe one inferred flow.

        Returns a result whose ``verification`` block upgrades the
        flow's inferred-only status to ``observed_skip_possible`` (the
        terminal step succeeded, normalised-equal, without its inferred
        predecessors), ``observed_sequence_enforced`` (full sequence ok,
        terminal-only rejected), ``inconclusive`` (both ran but the
        oracle could not separate them) or ``not_executed`` (gate or
        scope stopped the probe before any comparison).
        """
        steps = [str(s) for s in (flow.get("steps") or [])]
        terminal = str(flow.get("finalize_url")
                       or (steps[-1] if steps else ""))
        base_verification = dict(flow.get("verification") or {})
        probe_note = base_verification.get("required_probe") or (
            "From a canary account, invoke the terminal step directly "
            "without the preceding steps and read back persisted state "
            "(BusinessLogicEngine scenario, authorized only)")

        def _result(verification: dict, **extra) -> dict:
            out = {"host": flow.get("host"), "steps": steps,
                   "finalize_url": terminal, "verification": verification}
            out.update(extra)
            return out

        if len(steps) < 2 or not terminal:
            return _result({**base_verification,
                            "status": "not_executed",
                            "probe_executed": False,
                            "reason": "flow has fewer than 2 steps",
                            "required_probe": probe_note})
        from .business_logic import BusinessLogicEngine

        profiles = {p.get("url"): p for p in self._all_profiles()}

        def _step_for(url: str) -> dict:
            profile = profiles.get(url) or {}
            step = {"method": profile.get("method") or "GET", "url": url}
            params: dict = {}
            for param in profile.get("params") or []:
                if not isinstance(param, dict) or not param.get("name"):
                    continue
                if param.get("location") not in ("query", "hidden",
                                                 "form", "path"):
                    continue
                sample = param.get("value_sample")
                if sample:
                    params[str(param["name"])] = sample
            if params:
                step["params"] = params
            return step

        engine_cfg = dict(self.cfg)
        if engine_cfg.get("egress_guard") is False:
            # BusinessLogicEngine reads egress_guard from its nested
            # business_logic/settings config, not the top level other
            # engines use; mirror an explicit top-level opt-out so an
            # operator-wide egress_guard=false is honoured here too.
            nested = dict(engine_cfg.get("business_logic") or {})
            nested.setdefault("egress_guard", False)
            engine_cfg["business_logic"] = nested
        engine = BusinessLogicEngine.for_program(
            self.db, self.program_id, engine_cfg, transport=self.transport)
        assertion = {"field": "__flow_probe__", "op": "eq", "value": None}

        def _scenario(name: str, urls: list[str]) -> dict:
            scenario = {"name": name,
                        "steps": [_step_for(u) for u in urls],
                        "assertion": dict(assertion)}
            if identity:
                scenario["identity"] = identity
            if readback_step:
                scenario["readback"] = [dict(readback_step)]
            return scenario

        def _oracle_response(run_out: dict) -> dict:
            evidence = run_out.get("evidence") or {}
            readback = evidence.get("baseline_readback") or []
            if readback:
                return readback[-1] or {}
            baseline = evidence.get("baseline") or []
            return baseline[-1] if baseline else {}

        def _summary(run_out: dict) -> dict:
            resp = _oracle_response(run_out)
            return {"status": run_out.get("status"),
                    "reason": run_out.get("reason"),
                    "oracle_status": resp.get("status")}

        full = await engine.run(
            _scenario(f"flow-full:{terminal}", steps),
            authorized=authorized)
        if full.get("status") in ("skipped", "needs_manual") \
                or not full.get("evidence"):
            return _result(
                {**base_verification, "status": "not_executed",
                 "probe_executed": False,
                 "reason": full.get("reason")
                 or "baseline sequence did not execute",
                 "required_probe": probe_note},
                full=_summary(full))
        skipped = await engine.run(
            _scenario(f"flow-skip:{terminal}", [terminal]),
            authorized=authorized)
        if skipped.get("status") in ("skipped", "needs_manual") \
                or not skipped.get("evidence"):
            return _result(
                {**base_verification, "status": "inconclusive",
                 "probe_executed": True, "observed_order": False,
                 "reason": skipped.get("reason")
                 or "terminal-only probe did not execute",
                 "required_probe": probe_note},
                full=_summary(full), skip=_summary(skipped))
        full_resp = _oracle_response(full)
        skip_resp = _oracle_response(skipped)
        normalised_equal = (engine.normalizer.normalize(full_resp)
                            == engine.normalizer.normalize(skip_resp))

        def _ok(resp: dict) -> bool:
            status = resp.get("status")
            return isinstance(status, int) and 200 <= status < 400

        full_ok, skip_ok = _ok(full_resp), _ok(skip_resp)
        if full_ok and skip_ok and normalised_equal:
            status = "observed_skip_possible"
        elif full_ok and not skip_ok:
            status = "observed_sequence_enforced"
        else:
            status = "inconclusive"
        verification = {
            **base_verification,
            "status": status,
            "probe_executed": True,
            "observed_order": True,
            "basis": "business_logic_scenario_differential",
            "full_terminal_status": full_resp.get("status"),
            "skip_terminal_status": skip_resp.get("status"),
            "terminal_normalized_equal": normalised_equal,
            "full_ok": full_ok,
            "skip_ok": skip_ok,
            "readback_compared": bool(readback_step),
            "required_probe": probe_note,
        }
        return _result(verification, full=_summary(full),
                       skip=_summary(skipped))

    async def verify_flows(self, flows: list[dict] | None = None,
                           authorized: bool = False,
                           identity: str | None = None,
                           readback_step: dict | None = None) -> list[dict]:
        """Verify every inferred flow (or the supplied subset)."""
        chosen = flows if flows is not None else infer_flows(
            self._all_profiles())
        out: list[dict] = []
        for flow in chosen:
            out.append(await self.verify_flow(
                flow, authorized=authorized, identity=identity,
                readback_step=readback_step))
        return out

    def summary(self, record: bool = False, limit: int | None = None,
                sink: str | None = None, source_trust: str | None = None,
                boundary_limit: int = 200) -> dict:
        """Rich read model for API/GUI/dashboard: run counts plus the
        boundary rows, inferred flows (with verification status) and
        persisted deep hypotheses/flow hypotheses."""
        out = self.run(record=record, limit=limit)
        boundary_rows: list[dict] = []
        if hasattr(self.db, "list_trust_boundaries"):
            try:
                boundary_rows = self.db.list_trust_boundaries(
                    self.program_id, sink=sink, source_trust=source_trust,
                    limit=boundary_limit)
            except Exception:
                boundary_rows = []
        profiles = self._all_profiles(limit=limit)
        hyps: list[dict] = []
        try:
            hyps = [h for h in self.db.list_hypotheses(self.program_id, limit=500)
                    if h.get("category") in DEEP_CATEGORIES]
        except Exception:
            hyps = []
        return {**out,
                "boundary_rows": boundary_rows,
                "flows_detail": infer_flows(profiles),
                "hypotheses_detail": hyps}

    def run(self, record: bool = True, limit: int | None = None,
            requeue: bool = True) -> dict:
        # Chunked scan (500 profiles per query). ``limit=None``/``0``
        # scans every stored profile; an explicit cap is reported via
        # ``profiles_total``/``profiles_truncated`` instead of silently
        # analysing only the first page.
        profiles: list[dict] = []
        sink_counter: Counter = Counter()
        boundary_total = 0
        hyp_count = 0
        decisions = 0
        annotated_profiles = 0
        top: list[dict] = []
        profile_rows: list[dict] = []
        for profile in self._iter_profiles(limit=limit):
            profiles.append(profile)
            profile_rows.append({
                "url": profile.get("url") or "",
                "method": profile.get("method") or "GET",
                "classifications": profile.get("classifications") or [],
                "has_params": bool(profile.get("params")),
            })
            analysis = analyse_profile(profile)
            boundary_total += len(analysis["boundaries"])
            sink_counter.update(analysis["by_sink"])
            for hyp in boundary_hypotheses(profile):
                if record:
                    try:
                        self.db.add_hypothesis(
                            self.program_id,
                            hyp.get("url") or profile.get("url", ""),
                            hyp["category"],
                            hyp["statement"],
                            rationale=hyp["rationale"],
                            suggested_validation=hyp["suggested_validation"],
                            priority=hyp["priority"],
                            signals=hyp["signals"],
                            profile_id=profile.get("id"),
                        )
                    except Exception:
                        continue
                hyp_count += 1
            if record:
                # Persist the boundary annotation on the stored profile
                # (inside its params JSON) when it is missing or stale,
                # so every downstream params consumer sees source trust,
                # sink and expected defence. Idempotent: a re-run
                # recomputes identical annotations and rewrites nothing.
                stored_params = profile.get("params") or []
                annotated = annotate_parameters(
                    stored_params, profile.get("classifications") or []
                )
                if annotated != stored_params:
                    try:
                        self.db.upsert_endpoint_profile(
                            self.program_id,
                            profile.get("url") or "",
                            profile.get("method") or "GET",
                            {**profile, "params": annotated},
                        )
                        annotated_profiles += 1
                    except Exception:
                        pass
            if record and analysis["max_risk_points"] >= 25:
                if self._record_decision_once(profile, analysis):
                    decisions += 1
            profile_rows[-1]["max_risk_points"] = analysis["max_risk_points"]
            if analysis["max_risk_points"] >= 25:
                top.append(
                    {
                        "url": profile.get("url") or "",
                        "max_risk_points": analysis["max_risk_points"],
                        "by_sink": analysis["by_sink"],
                    }
                )
        flow_hyps = flow_hypotheses(profiles)
        profiles_by_url = {p.get("url"): p for p in profiles}
        flow_count = 0
        for hyp in flow_hyps:
            if record:
                anchor = profiles_by_url.get(hyp.get("url") or "")
                try:
                    self.db.add_hypothesis(
                        self.program_id,
                        hyp.get("url") or "",
                        hyp["category"],
                        hyp["statement"],
                        rationale=hyp["rationale"],
                        suggested_validation=hyp["suggested_validation"],
                        priority=hyp["priority"],
                        signals=hyp["signals"],
                        profile_id=(anchor or {}).get("id"),
                    )
                except Exception:
                    continue
            flow_count += 1
        top.sort(key=lambda t: -t["max_risk_points"])
        requeued = 0
        if record and requeue:
            requeued = self._enqueue_requeue(self._requeue_candidates(profile_rows))
        scanned = len(profiles)
        total = self._profiles_total(scanned)
        return {
            "profiles": scanned,
            "profiles_total": total,
            "profiles_truncated": scanned < total,
            "limit_applied": int(limit) if limit else None,
            "boundaries": boundary_total,
            "by_sink": dict(sink_counter),
            "hypotheses": hyp_count,
            "flow_hypotheses": flow_count,
            "flows": len(infer_flows(profiles)),
            "decisions_recorded": decisions,
            "annotated_profiles": annotated_profiles,
            "requeued": requeued,
            "top_boundaries": top[:10],
        }
