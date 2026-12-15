"""Security hypothesis engine + dynamic test planner.

Hypotheses are generated from endpoint profiles (application function,
understood parameters, auth/authz expectations) -- reasoning about what
an endpoint *does* -- rather than from a static vulnerability-name list.
The planner then maps each hypothesis to the existing platform executors
(access-control tests, CSRF engine, business-logic engine, vuln research
probes, security modules) so only relevant checks are planned per
endpoint. Nothing here executes requests; execution stays with the
existing engines and their authorization/opt-in gates.
"""

from __future__ import annotations

from .deep_assessment import boundary_hypotheses

__all__ = [
    "TestPlanner",
    "generate_hypotheses",
    "plan_for_profile",
    "workflow_hypotheses",
]

_STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


def _hyp(category: str, statement: str, rationale: str,
         suggested_validation: str, priority: int,
         signals: list[str]) -> dict:
    return {"category": category, "statement": statement,
            "rationale": rationale,
            "suggested_validation": suggested_validation,
            "priority": max(0, min(100, priority)), "signals": signals}


def workflow_hypotheses(profile: dict) -> list[dict]:
    """Business-workflow abuse hypotheses from application function."""
    classes = set(profile.get("classifications") or [])
    url = profile.get("url") or ""
    out: list[dict] = []

    def add(category: str, what: str, validation: str, priority: int,
            signals: list[str]) -> None:
        out.append(_hyp(
            category,
            f"{what} (workflow at {url})",
            f"endpoint classified as {', '.join(sorted(classes))}",
            validation, priority, signals))

    if "checkout" in classes or "payments" in classes:
        add("business_logic_price_tamper",
            "Prices/amounts may be client-controlled",
            "Tamper amount/price to 0, negative and fractional values; "
            "confirm by read-back of the created order (BusinessLogicEngine "
            "scenarios, authorized only).", 85, ["payments/checkout flow"])
        add("business_logic_workflow_skip",
            "The payment step may be skippable (order completes unpaid)",
            "Replay the final workflow step without payment; verify "
            "server-side state by read-back.", 80, ["payments/checkout flow"])
        add("business_logic_double_submit",
            "Duplicate submission may double-charge or double-create",
            "Submit the same payment/order twice concurrently; compare "
            "created records.", 65, ["payments/checkout flow"])
    if "orders" in classes or "invoices" in classes:
        add("business_logic_status_tamper",
            "Order/invoice status may be client-settable",
            "Tamper status/state fields; verify persisted state by "
            "read-back.", 75, ["orders/invoices flow"])
    if "registration" in classes:
        add("business_logic_mass_assignment",
            "Registration may accept privileged fields (role/is_author...)",
            "Submit privileged boolean/role fields at signup; re-login and "
            "check the effective privilege (BusinessLogicEngine "
            "run_mass_assignment, authorized only).", 85,
            ["registration flow"])
        add("business_logic_registration_abuse",
            "Registration controls (verification, uniqueness) may be weak",
            "Check e-mail verification enforcement and duplicate-account "
            "handling.", 60, ["registration flow"])
    if "messaging" in classes:
        add("business_logic_recipient_tamper",
            "Message recipient/ownership may be manipulable",
            "Cross-account recipient manipulation via AccessTestingEngine "
            "bola tests between two identities.", 75, ["messaging flow"])
    if "profile" in classes:
        add("business_logic_profile_tamper",
            "Profile fields may persist unprivileged-changeable state "
            "(flags, roles)",
            "Tamper boolean/role profile fields with read-back; check "
            "effective privilege after re-login.", 80, ["profile flow"])
    if "orders" in classes or "checkout" in classes:
        add("business_logic_coupon_abuse",
            "Discount/coupon logic may allow reuse or stacking",
            "Reuse a single-use coupon and combine discounts; verify "
            "totals by read-back.", 65, ["commerce flow tokens present"])
    return out


def generate_hypotheses(profile: dict) -> list[dict]:
    """Generate security hypotheses for one endpoint profile."""
    classes = set(profile.get("classifications") or [])
    params = profile.get("params") or []
    method = (profile.get("method") or "GET").upper()
    auth_required = profile.get("auth_required") or "unknown"
    out: list[dict] = []

    def kinds(*wanted: str) -> list[dict]:
        return [p for p in params if p.get("kind") in wanted]

    def names(rows: list[dict]) -> str:
        return ", ".join(p.get("name", "?") for p in rows[:4])

    # --- Authorization / ownership -------------------------------------
    id_params = kinds("identifier", "object_reference")
    if id_params and (classes & {"api", "administration", "orders",
                                  "invoices", "payments", "profile",
                                  "messaging", "file_download"}
                      or profile.get("authorization_expected")):
        out.append(_hyp(
            "authorization_missing",
            f"Object references ({names(id_params)}) may not be "
            "ownership-checked",
            "Endpoint returns object-scoped data and takes client-supplied "
            "references; horizontal authorization is the classic failure "
            "mode here.",
            "Run AccessTestingEngine idor/bola tests with two identities "
            "(authorized=True); a foreign object read is a finding only "
            "when the owner/oracle confirms mismatched content.",
            90, [f"identifier/references: {names(id_params)}"]))
    if "administration" in classes:
        out.append(_hyp(
            "admin_authorization_missing",
            "Administrative function may be reachable by lower roles",
            "Endpoint classified administration; privilege boundary must "
            "be enforced server-side regardless of UI hiding.",
            "Vertical tests (low role where high role is required) via "
            "AccessTestingEngine vertical kind between identities.",
            95, ["administration classification"]))
    if classes & {"api", "graphql"} and not id_params:
        out.append(_hyp(
            "api_authorization_surface",
            "API authorization model has not been evaluated",
            "API-classified endpoint; per-object authorization typically "
            "differs from session authentication.",
            "Map the permission matrix (AccessTestingEngine "
            "rebuild_permission_map), then targeted bola tests on "
            "discovered object routes.", 70, ["api/graphql classification"]))
    if "graphql" in classes:
        out.append(_hyp(
            "graphql_introspection_and_authz",
            "GraphQL introspection/schema exposure and per-field "
            "authorization are unverified",
            "GraphQL endpoint; introspection reveals the full schema and "
            "field-level authz is commonly missing.",
            "Safe introspection probe; per-field authorization checks "
            "against a second identity.", 65, ["graphql classification"]))

    # --- Authentication enforcement ------------------------------------
    if auth_required == "unknown" and (
            profile.get("sensitive_data") in {"likely", "possible"}):
        out.append(_hyp(
            "authentication_enforcement",
            "Sensitive endpoint may be reachable without authentication",
            "Profile expects authorization/sensitive data but discovery "
            "could not confirm an authentication requirement.",
            "Unauthenticated request comparison (MutationEngine "
            "strip_auth) -- 200-with-data vs 401/403/login redirect "
            "decides.", 82, ["auth requirement unknown", "sensitive data likely"]))
    if "authentication" in classes:
        out.append(_hyp(
            "authentication_strength",
            "Login flow may lack rate-limiting/lockout or MFA enforcement",
            "Authentication endpoint observed; credential attack "
            "resistance is a workflow property, not visible in one "
            "response.",
            "Check throttling/lockout behaviour and MFA observations from "
            "the auth-reasoning report; no credential stuffing.", 72,
            ["authentication classification"]))
    if "password_reset" in classes:
        out.append(_hyp(
            "password_reset_abuse",
            "Reset tokens/links may be predictable, non-expiring, or "
            "host-header dependent",
            "Password-reset flow: token entropy, expiry, single-use and "
            "reset-link host binding are the usual failure points.",
            "Request resets for a canary account and compare token "
            "properties/expiry/host; never target other users.", 85,
            ["password_reset classification"]))
    if "session" in classes:
        out.append(_hyp(
            "session_invalidation",
            "Logout may not invalidate the session server-side",
            "Logout endpoint observed; replaying the pre-logout session "
            "after logout distinguishes real invalidation from cookie "
            "deletion theatre.",
            "Capture session, logout, replay session against a protected "
            "endpoint (MutationEngine cookie replay).", 62,
            ["session classification"]))

    # --- CSRF ------------------------------------------------------------
    has_csrf_param = any(p.get("kind") == "csrf_token" for p in params)
    if method in _STATE_CHANGING and not has_csrf_param \
            and auth_required in {"yes", "unknown"}:
        out.append(_hyp(
            "csrf",
            "State-changing request has no observed anti-CSRF token",
            "Cookie-authenticated state change without a token parameter "
            "relies entirely on SameSite posture.",
            "CsrfEngine.analyze() for posture, then probe_exploit() "
            "canary with read-back (authorized opt-in).", 74,
            [f"{method} endpoint", "no csrf_token parameter observed"]))

    # --- Privilege fields / mass assignment ------------------------------
    role_params = kinds("role", "permission")
    priv_flags = [p for p in kinds("boolean_flag")
                  if (p.get("sensitivity") == "high")]
    if role_params or priv_flags:
        rows = role_params + priv_flags
        out.append(_hyp(
            "mass_assignment_privilege",
            f"Client-controlled privilege fields present ({names(rows)})",
            "Authorization-relevant fields are accepted from the client; "
            "server-side filtering may be missing (signup/profile tamper "
            "class).",
            "BusinessLogicEngine.run_mass_assignment with authorized=True; "
            "persisted privileged value after re-login confirms.",
            90, [f"privilege fields: {names(rows)}"]))

    # --- Files -----------------------------------------------------------
    if "file_upload" in classes or kinds("filename"):
        out.append(_hyp(
            "file_upload_validation",
            "Uploaded files may be insufficiently validated (type, "
            "content, storage path)",
            "File upload surface observed; extension/MIME-only checks and "
            "web-accessible storage are the typical weaknesses.",
            "Upload canary files (authorized, disposable account) and "
            "check stored type/location/content rendering.", 82,
            ["file upload surface"]))
    path_params = kinds("path", "filename")
    if path_params:
        out.append(_hyp(
            "path_traversal",
            f"Path-like parameters ({names(path_params)}) may reach the "
            "filesystem unsanitised",
            "Server-side resource locators supplied by the client are a "
            "traversal surface by construction.",
            "Safe canary traversal probes with unique markers; reflection "
            "alone is a candidate, file-content proof is required "
            "(VulnResearchEngine traversal).", 76,
            [f"path parameters: {names(path_params)}"]))

    # --- Redirect / injection / XSS surfaces -----------------------------
    if kinds("redirect"):
        out.append(_hyp(
            "open_redirect",
            "Redirect parameter may allow off-site destinations",
            "Client-controlled redirect targets are routinely "
            "allow-listed incompletely.",
            "External-host redirect probes (VulnResearchEngine redirect "
            "class, safe level).", 68, ["redirect parameter present"]))
    injectable = kinds("search_value", "filter", "sort")
    if injectable:
        out.append(_hyp(
            "injection_surface",
            f"Interpreted inputs ({names(injectable)}) may reach query/"
            "sort/filter logic unsanitised",
            "Search/filter/sort values are typically embedded into "
            "queries; context decides SQLi/XSS/taint outcomes.",
            "VulnResearchEngine safe-level probes for sqli/xss/ssrf with "
            "differential baselines and negative controls; promote only "
            "candidate-grade evidence.", 64,
            [f"interpreted inputs: {names(injectable)}"]))
    if "search" in classes and kinds("search_value", "filter"):
        out.append(_hyp(
            "reflected_xss_surface",
            "Search/reflection surface may echo input unescaped",
            "Search endpoints frequently reflect the query into results "
            "pages in HTML/attribute/JS contexts.",
            "Reflected-XSS module / VulnResearchEngine xss with "
            "payload-syntax oracle and negative control.", 66,
            ["search classification with reflected parameter"]))
    if classes & {"messaging", "profile"} and params:
        out.append(_hyp(
            "stored_xss_surface",
            "User-supplied stored content (messages/profile fields) may "
            "render unescaped to other users",
            "Persisted text fields rendered back into pages are the "
            "stored-XSS surface; attribute contexts (icon/avatar URLs) "
            "break out of quotes even when <> is escaped.",
            "Stored-XSS module (opt-in, authenticated canary account): "
            "benign persistence first, then verbatim-render payloads "
            "with read-back.", 76, ["stored content classification"]))

    # --- Business logic ---------------------------------------------------
    out.extend(workflow_hypotheses(profile))

    # --- Amount/price tamper (parameter-driven) ----------------------------
    money_params = kinds("amount", "price")
    if money_params and not (classes & {"checkout", "payments"}):
        out.append(_hyp(
            "business_logic_price_tamper",
            f"Money parameters ({names(money_params)}) may be "
            "client-controlled",
            "Amounts accepted from the client without server-side "
            "recomputation enable price tampering.",
            "BusinessLogicEngine price/quantity scenarios with read-back "
            "(authorized only).", 78, [f"money parameters: {names(money_params)}"]))

    # --- Disclosure ---------------------------------------------------------
    if classes & {"health", "metrics", "documentation", "configuration"}:
        out.append(_hyp(
            "information_disclosure",
            "Operational/config endpoint may leak internals",
            "Health/metrics/docs/config surfaces often expose versions, "
            "paths or secrets beyond their intended detail.",
            "Review response body/headers for version, path and secret "
            "material; findings need concrete leaked values.", 52,
            ["operational endpoint classification"]))

    # --- Filesystem/SSRF-ish URL params ------------------------------------
    url_params = [p for p in params
                  if (p.get("datatype") == "url")
                  or (p.get("kind") == "path" and "url" in (p.get("name") or ""))]
    if url_params:
        out.append(_hyp(
            "ssrf_surface",
            "Server-side URL fetching may be client-directed",
            "URL-valued parameters on server workflows can turn the "
            "application into an SSRF pivot.",
            "OOB-backed blind probes (VulnResearchEngine ssrf + OOB "
            "listener) with canary callbacks only.", 74,
            [f"url parameters: {names(url_params)}"]))

    # --- Network service exposure (port discovery) ---------------------
    services = [s for s in (profile.get("services") or [])
                if isinstance(s, dict)]
    risky = [s for s in services
             if (s.get("risk_level") or "") in {"high", "critical"}]
    if risky:
        labels = ", ".join(
            f"{s.get('service')}:{s.get('port')}" for s in risky[:4])
        out.append(_hyp(
            "network_service_exposure",
            f"High-risk network service(s) exposed on this host ({labels})",
            "Port discovery scored these services high/critical risk from "
            "service sensitivity, database/remote-access category, version "
            "disclosure, and plaintext posture.",
            "Validate through the network_exposure candidate pipeline; "
            "confirm business need, then ACL/VPN-restrict, patch, or "
            "disable banner/version disclosure.", 88,
            [f"exposed services: {labels}"]))

    # --- Trust-boundary / flow reasoning (deep_assessment) ----------------
    out.extend(boundary_hypotheses(profile))

    out.sort(key=lambda h: -h["priority"])
    return out


# Hypothesis category -> existing executor steps.
_PLAN_MAP: dict[str, list[dict]] = {
    "authorization_missing": [
        {"engine": "access_control", "kind": "idor",
         "authorized_required": True},
        {"engine": "access_control", "kind": "bola",
         "authorized_required": True},
    ],
    "api_authorization_surface": [
        {"engine": "access_control", "kind": "bola",
         "authorized_required": True},
    ],
    "admin_authorization_missing": [
        {"engine": "access_control", "kind": "vertical",
         "authorized_required": True},
        {"engine": "access_control", "kind": "horizontal",
         "authorized_required": True},
    ],
    "authentication_enforcement": [
        {"engine": "mutation", "kind": "strip_auth",
         "authorized_required": False},
    ],
    "csrf": [
        {"engine": "csrf", "kind": "analyze", "authorized_required": False},
        {"engine": "csrf", "kind": "probe_exploit",
         "authorized_required": True},
    ],
    "mass_assignment_privilege": [
        {"engine": "business_logic", "kind": "run_mass_assignment",
         "authorized_required": True},
    ],
    "business_logic_price_tamper": [
        {"engine": "business_logic", "kind": "run",
         "authorized_required": True},
    ],
    "business_logic_workflow_skip": [
        {"engine": "business_logic", "kind": "run",
         "authorized_required": True},
    ],
    "business_logic_status_tamper": [
        {"engine": "business_logic", "kind": "run",
         "authorized_required": True},
    ],
    "business_logic_profile_tamper": [
        {"engine": "business_logic", "kind": "run_mass_assignment",
         "authorized_required": True},
    ],
    "business_logic_recipient_tamper": [
        {"engine": "access_control", "kind": "bola",
         "authorized_required": True},
    ],
    "business_logic_double_submit": [
        {"engine": "business_logic", "kind": "run_race",
         "authorized_required": True},
    ],
    "business_logic_coupon_abuse": [
        {"engine": "business_logic", "kind": "run",
         "authorized_required": True},
    ],
    "business_logic_registration_abuse": [
        {"engine": "business_logic", "kind": "run_mass_assignment",
         "authorized_required": True},
    ],
    "injection_surface": [
        {"engine": "vuln_research", "kind": "audit_discovered",
         "authorized_required": False},
    ],
    "reflected_xss_surface": [
        {"engine": "security_module", "kind": "reflected-xss",
         "authorized_required": False},
    ],
    "stored_xss_surface": [
        {"engine": "security_module", "kind": "stored-xss",
         "authorized_required": True},
    ],
    "path_traversal": [
        {"engine": "vuln_research", "kind": "audit_discovered",
         "authorized_required": False},
    ],
    "open_redirect": [
        {"engine": "vuln_research", "kind": "audit_discovered",
         "authorized_required": False},
    ],
    "ssrf_surface": [
        {"engine": "vuln_research", "kind": "audit_discovered",
         "authorized_required": False},
    ],
    "file_upload_validation": [
        {"engine": "security_module", "kind": "upload-xss",
         "authorized_required": True},
        {"engine": "manual", "kind": "canary_upload_review",
         "authorized_required": True},
    ],
    "session_invalidation": [
        {"engine": "mutation", "kind": "cookie_replay",
         "authorized_required": True},
    ],
    "graphql_introspection_and_authz": [
        {"engine": "manual", "kind": "safe_introspection_probe",
         "authorized_required": False},
        {"engine": "access_control", "kind": "bola",
         "authorized_required": True},
    ],
    "websocket_authentication": [
        {"engine": "manual", "kind": "websocket_auth_review",
         "authorized_required": False},
    ],
    "authentication_strength": [
        {"engine": "manual", "kind": "auth_workflow_review",
         "authorized_required": False},
    ],
    "password_reset_abuse": [
        {"engine": "manual", "kind": "reset_token_review",
         "authorized_required": True},
    ],
    "information_disclosure": [
        {"engine": "manual", "kind": "response_review",
         "authorized_required": False},
    ],
    "network_service_exposure": [
        {"engine": "manual", "kind": "network_exposure_review",
         "authorized_required": False},
    ],
    "client_side_control_reliance": [
        {"engine": "business_logic", "kind": "run_mass_assignment",
         "authorized_required": True},
    ],
    "opaque_client_state": [
        {"engine": "manual", "kind": "opaque_state_review",
         "authorized_required": False},
        {"engine": "mutation", "kind": "param_value",
         "authorized_required": False},
        {"engine": "business_logic", "kind": "run_mass_assignment",
         "authorized_required": True},
    ],
    "canonicalization_boundary": [
        {"engine": "vuln_research", "kind": "audit_discovered",
         "authorized_required": False},
        {"engine": "mutation", "kind": "encoding_mutation",
         "authorized_required": False},
    ],
    "workflow_state_trust": [
        {"engine": "business_logic", "kind": "run",
         "authorized_required": True},
    ],
    "workflow_state_skip": [
        {"engine": "business_logic", "kind": "run",
         "authorized_required": True},
    ],
}

_STEP_LABEL = {
    ("access_control", "idor"): "Object reference manipulation (IDOR)",
    ("access_control", "bola"): "Broken object-level authorization (BOLA)",
    ("access_control", "vertical"): "Vertical privilege-boundary validation",
    ("access_control", "horizontal"): "Horizontal access validation",
    ("csrf", "analyze"): "CSRF posture analysis",
    ("csrf", "probe_exploit"): "CSRF canary exploit probe (read-back)",
    ("business_logic", "run"): "Business-logic scenario (read-back oracle)",
    ("business_logic", "run_mass_assignment"): "Mass-assignment persistence check",
    ("business_logic", "run_race"): "Race/double-submit validation",
    ("vuln_research", "audit_discovered"): "Safe-level injection probes with differential oracle",
    ("security_module", "reflected-xss"): "Reflected-XSS probe",
    ("security_module", "stored-xss"): "Authenticated stored-XSS probe (opt-in)",
    ("security_module", "upload-xss"): "Upload stored-XSS pack (opt-in)",
    ("mutation", "strip_auth"): "Unauthenticated enforcement check",
    ("mutation", "cookie_replay"): "Session replay after logout",
    ("mutation", "encoding_mutation"): "Encoding-layer differential check (canonicalisation)",
    ("mutation", "param_value"): "Opaque-state single-field tamper (read-back diff)",
    ("manual", "canary_upload_review"): "Canary upload storage/type review",
    ("manual", "safe_introspection_probe"): "Safe GraphQL introspection probe",
    ("manual", "websocket_auth_review"): "WebSocket auth-handshake review",
    ("manual", "auth_workflow_review"): "Authentication workflow review",
    ("manual", "reset_token_review"): "Password-reset token review (canary account)",
    ("manual", "response_review"): "Response content review for leaked internals",
    ("manual", "network_exposure_review"): "Network service exposure review",
    ("manual", "opaque_state_review"): "Opaque client-state integrity review",
}


class TestPlanner:
    """Builds per-endpoint testing plans from hypotheses.

    Plans reference existing executors only; this class performs no
    network activity and never bypasses their authorization gates --
    steps that need authorization are marked as such.
    """

    def plan_for_profile(self, profile: dict,
                         hypotheses: list[dict] | None = None,
                         adjustments: dict[str, int] | None = None) -> dict:
        hyps = hypotheses if hypotheses is not None \
            else generate_hypotheses(profile)
        adjustments = adjustments or {}
        steps: list[dict] = []
        seen: set[tuple[str, str]] = set()

        def push(engine: str, kind: str, authorized: bool, reason: str,
                 priority: int) -> None:
            key = (engine, kind)
            if key in seen:
                return
            seen.add(key)
            steps.append({
                "step": _STEP_LABEL.get(key, f"{engine}:{kind}"),
                "engine": engine, "kind": kind,
                "authorized_required": bool(authorized),
                "reason": reason, "priority": priority})

        # Always-on reasoning steps first (cheap, offline/differential).
        if profile.get("auth_required") == "unknown":
            push("mutation", "strip_auth", False,
                 "authentication requirement unconfirmed for a sensitive "
                 "endpoint", 82)
        for hyp in hyps:
            priority = hyp["priority"] + int(
                adjustments.get(hyp["category"], 0))
            priority = max(0, min(100, priority))
            for spec in _PLAN_MAP.get(hyp["category"], []):
                push(spec["engine"], spec["kind"],
                     spec["authorized_required"],
                     f"{hyp['category']}: {hyp['statement']}", priority)
        steps.sort(key=lambda s: -s["priority"])
        return {"url": profile.get("url", ""),
                "method": profile.get("method", "GET"),
                "classifications": profile.get("classifications") or [],
                "risk": profile.get("risk", "low"),
                "steps": steps,
                "hypotheses": [{"category": h["category"],
                                "priority": h["priority"],
                                "statement": h["statement"]}
                               for h in hyps]}

    def plan_for_profiles(self, profiles: list[dict],
                          adjustments: dict[str, int] | None = None) -> list[dict]:
        return [self.plan_for_profile(p, adjustments=adjustments)
                for p in profiles]


def plan_for_profile(profile: dict,
                     hypotheses: list[dict] | None = None,
                     adjustments: dict[str, int] | None = None) -> dict:
    return TestPlanner().plan_for_profile(profile, hypotheses, adjustments)
