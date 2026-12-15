"""AEK PolicyGate: reasoning proposals -> disposition, fail-closed.

Order of checks is deliberate: scope and authorization rejections apply in
every mode (including observe); mode only decides what happens to proposals
that pass all safety checks.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ...core.scope import host_of

VALID_MODES = {"observe", "approve", "auto"}


@dataclass
class ActionProposalInput:
    engine_kind: str
    target_ref: dict = field(default_factory=dict)
    confidence: float = 0.0
    hypothesis_id: int | None = None
    est_cost: dict = field(default_factory=dict)
    requires_authorized: bool = False
    root: str = ""


def _settings(cfg: dict | None) -> dict:
    cfg = cfg or {}
    nested = cfg.get("settings") if isinstance(cfg.get("settings"), dict) else None
    return nested or cfg


def target_host(target_ref: dict | None, root: str = "") -> str:
    ref = target_ref or {}
    for key in ("root", "host", "value", "url", "target"):
        val = ref.get(key)
        if val:
            host = host_of(str(val))
            if host:
                return host
    return host_of(root or "")


class PolicyGate:
    """Decide a proposal. Returns (disposition, reason).

    Dispositions match ActionProposal storage vocabulary:
    recorded (observe) | pending (awaiting approval) | approved | rejected.
    """

    @staticmethod
    def decide(proposal: ActionProposalInput | dict, *,
               scope=None, authorization=None, cfg: dict | None = None,
               program_extra: dict | None = None,
               active_probe_count_today: int = 0,
               root: str = "") -> tuple[str, str]:
        if isinstance(proposal, dict):
            proposal = ActionProposalInput(
                engine_kind=proposal.get("engine_kind", ""),
                target_ref=proposal.get("target_ref") or {},
                confidence=float(proposal.get("confidence") or 0.0),
                hypothesis_id=proposal.get("hypothesis_id"),
                est_cost=proposal.get("est_cost") or {},
                requires_authorized=bool(proposal.get("requires_authorized", False)),
                root=proposal.get("root") or "")
        settings = _settings(cfg)
        extra = program_extra or {}
        mode = str(extra.get("reasoning_mode") or settings.get("reasoning_mode") or "observe").lower()
        if mode not in VALID_MODES:
            mode = "observe"
        host = target_host(proposal.target_ref, proposal.root or root)
        action = proposal.engine_kind.split(":")[0] or "scan"

        # 1. scope (deny-wins semantics live in Scope/ProgramScope)
        if scope is not None and host:
            is_in = getattr(scope, "is_in_scope", None)
            if callable(is_in) and not is_in(host):
                return "rejected", f"target {host} is out of scope"

        # 2. authorization for active probes
        if proposal.requires_authorized:
            if authorization is None:
                return ("rejected",
                        "active probe requires authorization; none configured")
            covers = getattr(authorization, "covers", None)
            if callable(covers) and host and not covers(host, action):
                # authorization roots are matched against the full root ref;
                # fall back to host check already attempted by covers()
                return ("rejected",
                        f"authorization does not cover {host} action {action}")

        # 3. confidence
        min_conf = float(settings.get("reasoning_min_confidence", 0.7))
        if float(proposal.confidence or 0.0) < min_conf:
            return ("rejected",
                    f"confidence {proposal.confidence} below minimum {min_conf}")

        # 4. budget (active probes only)
        if proposal.requires_authorized:
            budget = extra.get("reasoning_daily_active_probe_budget")
            if budget is None:
                budget = settings.get("reasoning_daily_active_probe_budget", 0)
            budget = int(budget or 0)
            if int(active_probe_count_today or 0) >= budget:
                return ("rejected",
                        f"active probe budget exhausted ({active_probe_count_today}/{budget})")

        # 5. mode
        if mode == "observe":
            return "recorded", "reasoning mode=observe; recorded only"
        if mode == "approve":
            return "pending", "awaiting operator approval"
        return "approved", "auto-approved by policy gate"
